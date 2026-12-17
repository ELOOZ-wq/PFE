/**
 * SCRUM-21 : Connecteur Node.js de récupération et de normalisation des flux Wazuh.
 *
 * Principe : toutes les 2 secondes, le connecteur interroge l'indexer Wazuh
 * (index wazuh-alerts-*) pour récupérer les alertes plus récentes que la dernière
 * enregistrée, les normalise puis les insère dans la collection `journaux`.
 *
 * Robustesse : si Wazuh ou MongoDB est injoignable, l'erreur est journalisée,
 * le connecteur attend (délai croissant jusqu'à 30 s) puis reprend tout seul.
 * Les doublons sont évités grâce à l'index unique sur `id_wazuh`.
 *
 * Utilisation autonome (depuis le dossier server) : npm run connecteur
 * Depuis le serveur Express : require('./services/connecteur_wazuh').demarrer_connecteur(base)
 */
const chemin = require('path');
require('dotenv').config({ path: chemin.resolve(__dirname, '../../../.env') });
const fs = require('fs');
const https = require('https');
const axios = require('axios');
const { MongoClient } = require('mongodb');

const configuration = {
  url_indexer: process.env.WAZUH_INDEXER_URL || 'https://localhost:9200',
  utilisateur_indexer: process.env.WAZUH_INDEXER_USER || 'admin',
  mot_de_passe_indexer: process.env.WAZUH_INDEXER_PASSWORD || '',
  chemin_certificat_ca: process.env.WAZUH_CA_PATH || '', // vide = certificat auto-signé accepté (laboratoire uniquement)
  intervalle_ms: Number(process.env.WAZUH_SYNC_INTERVAL_MS || 2000), // < 5 s exigé par le ticket
  taille_lot: 500,
  delai_max_reprise_ms: 30000,
};

// Client HTTP vers l'indexer Wazuh
const agent_https = new https.Agent(
  configuration.chemin_certificat_ca
    ? { ca: fs.readFileSync(configuration.chemin_certificat_ca) }
    : { rejectUnauthorized: false }
);
const client_indexer = axios.create({
  baseURL: configuration.url_indexer,
  httpsAgent: agent_https,
  auth: { username: configuration.utilisateur_indexer, password: configuration.mot_de_passe_indexer },
  timeout: 5000,
});

/**
 * Convertit l'horodatage Wazuh ("2026-12-17T20:00:00.123+0000") en objet Date.
 * @param {string} horodatage_wazuh
 * @returns {Date}
 */
function convertir_horodatage(horodatage_wazuh) {
  const format_iso = String(horodatage_wazuh).replace(/([+-]\d{2})(\d{2})$/, '$1:$2');
  const date = new Date(format_iso);
  return isNaN(date) ? new Date() : date;
}

/**
 * Transforme une alerte brute de l'indexer en document conforme à la collection `journaux`.
 * @param {object} resultat - un élément de hits.hits renvoyé par l'indexer
 * @returns {object} journal normalisé
 */
function normaliser_alerte(resultat) {
  const alerte = resultat._source || {};
  const donnees = alerte.data || {};
  const donnees_windows = donnees.win?.eventdata || {};
  return {
    id_wazuh: resultat._id,
    horodatage: convertir_horodatage(alerte.timestamp),
    source: alerte.agent?.name || alerte.manager?.name || 'inconnu',
    type_evenement: alerte.rule?.groups?.[0] || alerte.decoder?.name || 'inconnu',
    message_brut: alerte.full_log || alerte.rule?.description || JSON.stringify(alerte),
    description: alerte.rule?.description ?? null,
    niveau: alerte.rule?.level ?? null,
    ip_source: donnees.srcip || donnees_windows.ipAddress || null,
    ip_destination: donnees.dstip || null,
    utilisateur: donnees.dstuser || donnees.srcuser || donnees_windows.targetUserName || null,
    machine: alerte.agent?.name ?? null,
    contenu_json: alerte,
  };
}

/**
 * Récupère dans MongoDB l'horodatage du journal le plus récent (point de reprise).
 * @param {Collection} collection_journaux
 * @returns {Promise<Date>}
 */
async function lire_dernier_horodatage(collection_journaux) {
  const dernier = await collection_journaux.find({}, { projection: { horodatage: 1 } })
    .sort({ horodatage: -1 }).limit(1).next();
  return dernier ? dernier.horodatage : new Date(Date.now() - 5 * 60 * 1000); // sinon : 5 dernières minutes
}

/**
 * Interroge l'indexer pour les alertes postérieures (ou égales) à une date donnée.
 * "gte" plutôt que "gt" pour ne rien rater à la même milliseconde ; les doublons sont ignorés à l'insertion.
 * @param {Date} depuis
 * @returns {Promise<object[]>} liste de hits
 */
async function recuperer_alertes_wazuh(depuis) {
  const reponse = await client_indexer.post('/wazuh-alerts-*/_search', {
    size: configuration.taille_lot,
    sort: [{ timestamp: { order: 'asc' } }],
    query: { range: { timestamp: { gte: depuis.toISOString() } } },
  });
  return reponse.data?.hits?.hits || [];
}

/**
 * Insère les journaux en ignorant les doublons (code 11000).
 * @returns {Promise<number>} nombre de nouveaux journaux insérés
 */
async function inserer_journaux(collection_journaux, journaux) {
  if (journaux.length === 0) return 0;
  try {
    const resultat = await collection_journaux.insertMany(journaux, { ordered: false });
    return resultat.insertedCount;
  } catch (erreur) {
    const erreurs = erreur.writeErrors || [];
    const erreurs_reelles = erreurs.filter((e) => e.code !== 11000);
    if (erreurs.length > 0 && erreurs_reelles.length === 0) {
      return erreur.result?.insertedCount ?? erreur.insertedCount ?? 0; // seulement des doublons : normal
    }
    throw erreur;
  }
}

/**
 * Lance la boucle de synchronisation Wazuh → MongoDB. Ne s'arrête jamais sur une erreur.
 * @param {Db} base - base MongoDB déjà connectée
 * @returns {{ arreter: Function }} permet d'arrêter proprement le connecteur
 */
function demarrer_connecteur(base) {
  const collection_journaux = base.collection('journaux');
  let delai_reprise_ms = configuration.intervalle_ms;
  let minuterie = null;
  let actif = true;

  async function cycle_synchronisation() {
    let prochain_delai = configuration.intervalle_ms;
    try {
      const depuis = await lire_dernier_horodatage(collection_journaux);
      const resultats = await recuperer_alertes_wazuh(depuis);
      const nombre_inseres = await inserer_journaux(collection_journaux, resultats.map(normaliser_alerte));
      if (nombre_inseres > 0) console.log(`[connecteur] ${nombre_inseres} nouveau(x) journal(aux) enregistré(s)`);
      if (delai_reprise_ms > configuration.intervalle_ms) console.log('[connecteur] connexion rétablie, synchronisation reprise');
      delai_reprise_ms = configuration.intervalle_ms;
      if (resultats.length === configuration.taille_lot) prochain_delai = 0; // retard à rattraper : on enchaîne
    } catch (erreur) {
      delai_reprise_ms = Math.min(delai_reprise_ms * 2, configuration.delai_max_reprise_ms);
      prochain_delai = delai_reprise_ms;
      console.error(`[connecteur] Wazuh ou MongoDB injoignable (${erreur.code || erreur.message}), nouvel essai dans ${prochain_delai / 1000} s`);
    }
    if (actif) minuterie = setTimeout(cycle_synchronisation, prochain_delai);
  }

  cycle_synchronisation();
  return {
    arreter() { actif = false; clearTimeout(minuterie); },
  };
}

// Exécution autonome (hors serveur Express)
if (require.main === module) {
  const client_mongo = new MongoClient(process.env.MONGODB_URI || 'mongodb://localhost:27017/cmrl');
  client_mongo.connect()
    .then(() => {
      console.log('[connecteur] démarré, interrogation de', configuration.url_indexer);
      const connecteur = demarrer_connecteur(client_mongo.db()); // base indiquée dans l'URI
      process.on('SIGINT', async () => { connecteur.arreter(); await client_mongo.close(); process.exit(0); });
    })
    .catch((erreur) => { console.error('Connexion MongoDB impossible :', erreur.message); process.exit(1); });

  // Filet de sécurité : aucune erreur imprévue ne doit faire tomber le processus
  process.on('unhandledRejection', (raison) => console.error('[connecteur] erreur non gérée :', raison));
}

module.exports = { demarrer_connecteur, normaliser_alerte, convertir_horodatage };
