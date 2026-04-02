const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');

const userSchema = new mongoose.Schema({
  username: { 
    type: String, 
    required: true, 
    unique: true, 
    trim: true 
  },
  // 使用加鹽的現代雜湊演算法 (如 bcrypt) [cite: 50]
  passwordHash: { 
    type: String, 
    required: true 
  },
  // OTP 雙重認證的密鑰 (如 speakeasy 生成的 base32 secret) [cite: 53]
  otpSecret: { 
    type: String,
    default: '' // 暫時給預設值，待後續實作 OTP 時再修改
  },
  // 伺服器只儲存公鑰 (Public Key)，供其他使用者發起安全連線 [cite: 60]
  // 可以是 RSA 或 Ed25519 的公鑰字串
  identityPublicKey: { 
    type: String, 
    default: '' // 暫時給預設值，待後續實作 E2EE 時再修改
  },
  // DH Key Exchange 使用的公鑰 (通常是 X25519)
  dhPublicKey: {
    publicKey: { type: String, default: '' },
    signature: { type: String, default: '' } // 使用 identityPrivateKey 對 publicKey 進行的數位簽章
  }
}, { timestamps: true }); // 自動產生 createdAt 和 updatedAt

// 在儲存到資料庫前，將密碼進行 hash 處理
userSchema.pre('save', async function() {
  // 如果密碼沒有被修改，就跳過 hash 處理
  if (!this.isModified('passwordHash')) {
    return;
  }

  try {
    // 產生 salt 並進行 hash
    const salt = await bcrypt.genSalt(10);
    this.passwordHash = await bcrypt.hash(this.passwordHash, salt);
  } catch (error) {
    throw error;
  }
});

// 建立一個方法來比對密碼
userSchema.methods.matchPassword = async function(enteredPassword) {
  return await bcrypt.compare(enteredPassword, this.passwordHash);
};

module.exports = mongoose.model('User', userSchema);