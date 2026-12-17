import mongoose from 'mongoose';

const configSchema = new mongoose.Schema({
  name: { type: String, required: true },
  source_type: { type: String, required: true }, // FW, VPN, AV
  ip: { type: String, required: true },
  api_key: { type: String, required: true },
  threshold: { type: Number, default: 10 },
  validation_humaine: { type: Boolean, default: false },
  is_active: { type: Boolean, default: true }
});

export default mongoose.model('Config', configSchema);