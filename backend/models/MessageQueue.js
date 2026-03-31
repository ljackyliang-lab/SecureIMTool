const mongoose = require('mongoose');

const messageQueueSchema = new mongoose.Schema({
  // 專題要求 (R9)：防重放攻擊的 Unique ID (由前端產生) [cite: 76]
  messageId: { 
    type: String, 
    required: true, 
    unique: true 
  },
  sender: { 
    type: mongoose.Schema.Types.ObjectId, 
    ref: 'User', 
    required: true 
  },
  recipient: { 
    type: mongoose.Schema.Types.ObjectId, 
    ref: 'User', 
    required: true 
  },
  // 核心：這裡只能存加密過後的密文 (Ciphertext) 以及加密參數 (Nonce/IV)
  // 絕對不能有明文！TTL (自毀時間) 和 metadata 也應該被綁定在 AD 裡面加密 [cite: 75]
  encryptedPayload: {
    type: String, 
    required: true 
  },
  // 專題要求 (R17)：傳遞狀態 [cite: 100]
  status: {
    type: String,
    enum: [
      'sent',     // 伺服器已收到 (存入資料庫) [cite: 101]
      'delivered' // 已成功推送到接收方的 WebSocket (或收到接收方的 Ack) [cite: 102]
    ],
    default: 'sent'
  },
  // 專題要求 (R12/R21)：伺服器盡力刪除過期密文 [cite: 85, 114]
  // 當時間超過 expireAt 設定的時間，MongoDB 會在背景自動刪除這筆資料！
  expireAt: { 
    type: Date, 
    required: true 
  }
}, { timestamps: true });

// 建立 TTL 索引
// 監控 expireAt 欄位，時間一到自動銷毀
messageQueueSchema.index({ expireAt: 1 }, { expireAfterSeconds: 0 });

module.exports = mongoose.model('MessageQueue', messageQueueSchema);