const mongoose = require('mongoose');

const friendshipSchema = new mongoose.Schema({
  // 發送邀請的人
  requester: { 
    type: mongoose.Schema.Types.ObjectId, 
    ref: 'User', 
    required: true 
  },
  // 接收邀請的人
  recipient: { 
    type: mongoose.Schema.Types.ObjectId, 
    ref: 'User', 
    required: true 
  },
  // 關係狀態 [cite: 92, 94]
  status: { 
    type: String, 
    enum: [
      'pending',  // 待確認
      'accepted', // 已接受 (成為好友)
      'declined', // 已拒絕
      'blocked'   // 已封鎖
    ], 
    default: 'pending' 
  }
}, { timestamps: true });

// 確保兩個人之間只會有一種狀態紀錄 (避免重複發送邀請)
friendshipSchema.index({ requester: 1, recipient: 1 }, { unique: true });

module.exports = mongoose.model('Friendship', friendshipSchema);