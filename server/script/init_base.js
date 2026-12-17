/**
 * SCRUM-20 : Initialisation des collections, schémas et index de la base MongoDB.
 *
 * Objectif : créer (ou mettre à jour) les 5 collections de la plateforme avec une
 * validation de schéma JSON stricte, puis vérifier qu'un journal incomplet est bien rejeté.
 *
 * Utilisation (depuis le dossier server) : npm run init-base
 * Variable d'environnement (fichier .env à la racine du dépôt) : MONGODB_URI
 */
const chemin = require('path');
require('dotenv').config({ path: chemin.resolve(__dirname, '../../.env') });
const { MongoClient } = require('mongodb');

// L'URI contient déjà le nom de la base (ex. mongodb://localhost:27017/cmrl)
const URI_MONGO = process.env.MONGODB_URI || 'mongodb://localhost:27017/cmrl';

// Type réutilisable : chaîne de caractères ou valeur absente (null)
const chaine_ou_null = { bsonType: ['string', 'null'] };

// Schémas de validation de chaque collection
const schemas_collections = {
  journaux: {
    bsonType: 'object',
    required: ['horodatage', 'source', 'type_evenement', 'message_brut'],
    properties: {
      horodatage: { bsonType: 'date', description: 'Date ISO de l\'événement (obligatoire)' },
      source: { bsonType: 'string', description: 'Machine ou agent émetteur (obligatoire)' },
      type_evenement: { bsonType: 'string', description: 'Catégorie de l\'événement (obligatoire)' },
      message_brut: { bsonType: 'string', description: 'Message original intact (obligatoire)' },
      id_wazuh: chaine_ou_null,
      description: chaine_ou_null,
      niveau: { bsonType: ['number', 'null'] },
      ip_source: chaine_ou_null,
      ip_destination: chaine_ou_null,
      utilisateur: chaine_ou_null,
      machine: chaine_ou_null,
      contenu_json: { bsonType: ['object', 'null'], description: 'Alerte Wazuh complète, pour l\'affichage déplié' },
    },
  },
  regles: {
    bsonType: 'object',
    required: ['nom', 'active', 'criticite', 'mode_playbook'],
    properties: {
      nom: { bsonType: 'string' },
      description: chaine_ou_null,
      active: { bsonType: 'bool' },
      champ_surveille: chaine_ou_null,
      seuil: { bsonType: ['number', 'null'] },
      fenetre_secondes: { bsonType: ['number', 'null'] },
      criticite: { enum: ['faible', 'moyenne', 'haute', 'critique'] },
      mode_playbook: { enum: ['automatique', 'semi_automatique', 'aucun'] },
    },
  },
  alertes: {
    bsonType: 'object',
    required: ['horodatage', 'severite', 'origine', 'statut'],
    properties: {
      horodatage: { bsonType: 'date' },
      severite: { enum: ['faible', 'moyenne', 'haute', 'critique'] },
      origine: { enum: ['regle', 'ia'] },
      id_declencheur: chaine_ou_null,
      journaux_associes: { bsonType: 'array' },
      statut: { enum: ['nouvelle', 'en_attente_validation', 'remediee', 'faux_positif'] },
    },
  },
  utilisateurs: {
    bsonType: 'object',
    required: ['nom_utilisateur', 'email', 'mot_de_passe_hash', 'role', 'statut'],
    properties: {
      nom_utilisateur: { bsonType: 'string' },
      email: { bsonType: 'string' },
      mot_de_passe_hash: { bsonType: 'string' },
      secret_totp: chaine_ou_null,
      role: { enum: ['analyste', 'administrateur'] },
      statut: { enum: ['en_attente', 'actif', 'revoque'] },
      date_creation: { bsonType: 'date' },
    },
  },
  journal_audit: {
    bsonType: 'object',
    required: ['horodatage', 'utilisateur', 'action', 'hash_precedent', 'hash'],
    properties: {
      horodatage: { bsonType: 'date' },
      utilisateur: { bsonType: 'string' },
      action: { bsonType: 'string' },
      details: { bsonType: ['object', 'null'] },
      hash_precedent: { bsonType: 'string', description: 'Empreinte SHA-256 de l\'entrée précédente' },
      hash: { bsonType: 'string', description: 'Empreinte SHA-256 de cette entrée' },
    },
  },
};

// Index de chaque collection (accélèrent les recherches du Log Explorer et évitent les doublons)
const index_collections = {
  journaux: [
    { cle: { horodatage: -1 } },
    { cle: { ip_source: 1 } },
    { cle: { utilisateur: 1 } },
    { cle: { machine: 1 } },
    { cle: { id_wazuh: 1 }, options: { unique: true, sparse: true } }, // empêche d'insérer deux fois la même alerte
  ],
  regles: [{ cle: { nom: 1 }, options: { unique: true } }],
  alertes: [{ cle: { horodatage: -1 } }, { cle: { statut: 1 } }],
  utilisateurs: [
    { cle: { email: 1 }, options: { unique: true } },
    { cle: { nom_utilisateur: 1 }, options: { unique: true } },
  ],
  journal_audit: [{ cle: { horodatage: 1 } }],
};

/**
 * Crée la collection si elle n'existe pas, sinon met à jour son schéma de validation.
 * @param {Db} base - base MongoDB
 * @param {string} nom_collection - nom de la collection
 * @param {object} schema - schéma $jsonSchema
 */
async function creer_ou_mettre_a_jour_collection(base, nom_collection, schema) {
  const options_validation = {
    validator: { $jsonSchema: schema },
    validationLevel: 'strict',
    validationAction: 'error', // rejette le document au lieu de simplement avertir
  };
  const existe = (await base.listCollections({ name: nom_collection }).toArray()).length > 0;
  if (existe) {
    await base.command({ collMod: nom_collection, ...options_validation });
    console.log(`  ↻ ${nom_collection} : schéma mis à jour`);
  } else {
    await base.createCollection(nom_collection, options_validation);
    console.log(`  ✓ ${nom_collection} : collection créée`);
  }
}

/**
 * Vérifie le critère d'acceptation : un journal sans champ obligatoire doit être rejeté.
 * @param {Db} base - base MongoDB
 * @returns {Promise<boolean>} true si le rejet fonctionne
 */
async function verifier_validation_journaux(base) {
  try {
    await base.collection('journaux').insertOne({ source: 'test', message_brut: 'document incomplet' });
    console.error('  ✗ ERREUR : un journal incomplet a été accepté');
    return false;
  } catch (erreur) {
    if (erreur.code === 121) { // 121 = échec de la validation de document
      console.log('  ✓ Un journal sans horodatage/type_evenement est bien rejeté');
      return true;
    }
    throw erreur;
  }
}

/** Point d'entrée : crée les collections, les index puis lance la vérification. */
async function initialiser_base() {
  const client = new MongoClient(URI_MONGO);
  try {
    await client.connect();
    const base = client.db(); // base indiquée dans l'URI
    console.log(`Connexion à ${base.databaseName} réussie\n\nCollections :`);

    for (const [nom_collection, schema] of Object.entries(schemas_collections)) {
      await creer_ou_mettre_a_jour_collection(base, nom_collection, schema);
    }

    console.log('\nIndex :');
    for (const [nom_collection, liste_index] of Object.entries(index_collections)) {
      for (const { cle, options } of liste_index) {
        await base.collection(nom_collection).createIndex(cle, options || {});
      }
      console.log(`  ✓ ${nom_collection} : ${liste_index.length} index`);
    }

    console.log('\nVérification :');
    const validation_ok = await verifier_validation_journaux(base);
    process.exitCode = validation_ok ? 0 : 1;
  } finally {
    await client.close();
  }
}

if (require.main === module) {
  initialiser_base().catch((erreur) => {
    console.error('Échec de l\'initialisation :', erreur.message);
    process.exit(1);
  });
}

module.exports = { initialiser_base, schemas_collections };
