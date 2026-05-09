const express = require('express');
const cors = require('cors');
const dotenv = require('dotenv');
const mongoose = require('mongoose');
const speakeasy = require('speakeasy');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');
const http = require('http');
const { Server } = require('socket.io');

dotenv.config();

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  cors: {
    origin: 'http://localhost:5173',
    credentials: true
  }
}); //attach socket io to http server

const PORT = process.env.PORT || 3001;

// Middleware
app.use(cors({
  origin: 'http://localhost:5173', // accept all route of frontend access backend
  credentials: true // accept frontend cookie request
}));
app.use(express.json());
app.use(cookieParser()); // parse Cookie to json

// --- Socket.io Setup ---
const onlineUsers = new Map(); // userId -> socketId

io.use((socket, next) => {
  // 從 socket headers 中讀取 cookie
  const cookieHeader = socket.request.headers.cookie;
  if (!cookieHeader) return next(new Error('Authentication error'));

  // 簡單解析 jwt cookie
  const tokenMatch = cookieHeader.match(/jwt=([^;]+)/);
  const token = tokenMatch ? tokenMatch[1] : null;

  if (!token) return next(new Error('Authentication error'));

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    socket.user = decoded; // { userId, username, ... }
    next();
  } catch (err) {
    next(new Error('Authentication error'));
  }
}); //verify user jwt token before connection

io.on('connection', (socket) => {
  console.log(`User connected: ${socket.user.username} (${socket.id})`);
  
  // 記錄上線使用者
  onlineUsers.set(socket.user.userId, socket.id);
  
  // 當新使用者連線時，回傳當前所有在線的 userId 陣列給他
  socket.emit('onlineUsersList', Array.from(onlineUsers.keys()));

  // 廣播上線狀態給其他人
  socket.broadcast.emit('userStatusChange', { userId: socket.user.userId, status: 'online' });

  socket.on('disconnect', () => {
    console.log(`User disconnected: ${socket.user.username}`);
    onlineUsers.delete(socket.user.userId);
    // 廣播離線狀態給其他人
    io.emit('userStatusChange', { userId: socket.user.userId, status: 'offline' });
  });
});

// 將 io 和 onlineUsers 附加到 req，方便在 API route 中使用
app.use((req, res, next) => {
  req.io = io;
  req.onlineUsers = onlineUsers;
  next();
});

// Database Connection
let dbStatus = 'Disconnected';
mongoose.connect(process.env.MONGO_URI || 'mongodb://localhost:27017/test')
  .then(() => {
    console.log('Successfully connected to MongoDB Atlas');
    dbStatus = 'Connected';
  })
  .catch((error) => {
    console.error('Error connecting to MongoDB:', error.message);
    dbStatus = 'Connection Failed';
  });

// Mongoose Models
const Example = require('./models/Example');
const User = require('./models/User');
const Friendship = require('./models/Friendship');
const MessageQueue = require('./models/MessageQueue');

// Basic Route
app.get('/', (req, res) => {
  res.send('Hello from Express Backend!');
});

// API Route Example
app.get('/api/status', (req, res) => {
  res.json({
    status: 'success',
    message: 'Backend API is running properly!',
    dbStatus: dbStatus,
    timestamp: new Date().toISOString()
  });
});

// --- Auth Routes ---

// 註冊 (Register)
app.post('/api/auth/register', async (req, res) => {
  try {
    const { username, password } = req.body;

    // 檢查使用者是否已存在
    const userExists = await User.findOne({ username });
    if (userExists) {
      return res.status(400).json({ message: 'User already exists' });
    }

    // 產生 TOTP Secret
    const secret = speakeasy.generateSecret({ length: 20 });
    const otpSecret = secret.base32;

    // 建立新使用者
    const user = new User({
      username,
      passwordHash: password, 
      otpSecret: otpSecret, //save otpSecret to database
    });
    
    // 儲存使用者，這會觸發 pre('save') hook
    await user.save();

    res.status(201).json({
      _id: user._id,
      username: user.username,
      message: 'Registration successful',
      otpSecret: otpSecret 
    });
    
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// 登入 (Login)
app.post('/api/auth/login', async (req, res) => {
  try {
    const { username, password, totpCode } = req.body;

    // 尋找使用者
    const user = await User.findOne({ username });

    // 檢查使用者是否存在，並驗證密碼
    if (user && (await user.matchPassword(password))) {
      
      // 驗證 TOTP
      if (!totpCode) {
        return res.status(400).json({ message: 'TOTP code is required for login' });
      }

      const isTotpValid = speakeasy.totp.verify({
        secret: user.otpSecret,
        encoding: 'base32',
        token: totpCode,
        window: 1 // 容許前後 30 秒的誤差
      });

      if (!isTotpValid) {
        return res.status(401).json({ message: 'Invalid TOTP code' });
      }

      // 生成 JWT Token，包含 username 和 userId，時效設定為 1 小時 (1h)
      const token = jwt.sign(
        { userId: user._id, username: user.username },
        process.env.JWT_SECRET,
        { expiresIn: '1h' }
      );

      // 將 JWT 放入 HttpOnly Cookie 中
      res.cookie('jwt', token, {
        httpOnly: true,
        secure: process.env.NODE_ENV !== 'development', // 在正式環境需設為 true (https)
        sameSite: 'strict', // 防止 CSRF 攻擊
        maxAge: 60 * 60 * 1000 // 1小時 (單位: 毫秒)
      });

      // 如果密碼和 TOTP 都正確，登入成功
      res.json({
        _id: user._id,
        username: user.username,
        message: 'Login successful'
      });
    } else {
      res.status(401).json({ message: 'Invalid username or password' });
    }
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// 登出 (Logout) - 清除 Cookie
app.post('/api/auth/logout', (req, res) => {
  res.cookie('jwt', '', {
    httpOnly: true,
    expires: new Date(0) // 立即過期
  });
  res.status(200).json({ message: 'Logged out successfully' });
});

// --- Protected Route Middleware ---
const protect = (req, res, next) => {
  let token;
  // 從 cookie 中取得 jwt token
  token = req.cookies.jwt;

  if (token) {
    try {
      // 驗證 token
      const decoded = jwt.verify(token, process.env.JWT_SECRET);
      req.user = decoded; // 將解碼後的使用者資訊附加到 req 上
      next();
    } catch (error) {
      res.status(401).json({ message: 'Not authorized, token failed' });
    }
  } else {
    res.status(401).json({ message: 'Not authorized, no token' });
  }
};

// --- Protected Route Example ---
app.get('/api/auth/profile', protect, (req, res) => {
  res.status(200).json({
    message: 'This is a protected route',
    user: req.user
  });
});

// 更新使用者的 Identity Public Key 與 DH Public Key
app.post('/api/auth/update-public-key', protect, async (req, res) => {
  try {
    const { identityPublicKey, dhPublicKeyPayload } = req.body;
    
    if (!identityPublicKey || !dhPublicKeyPayload || !dhPublicKeyPayload.publicKey || !dhPublicKeyPayload.signature) {
      return res.status(400).json({ message: 'Both Identity public key and DH public key payload (with signature) are required' });
    }

    const updatedUser = await User.findByIdAndUpdate(
      req.user.userId,
      {
        $set: {
          identityPublicKey: identityPublicKey,
          dhPublicKey: {
            publicKey: dhPublicKeyPayload.publicKey,
            signature: dhPublicKeyPayload.signature
          }
        }
      },
      { returnDocument: 'after' }
    );

    if (!updatedUser) {
      return res.status(404).json({ message: 'User not found' });
    }

    console.log(`[Success] Public keys updated in MongoDB for user: ${updatedUser.username}`);
    res.status(200).json({ message: 'Public keys updated successfully' });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// --- Friends API Routes ---

// 發送好友請求
app.post('/api/friends/request', protect, async (req, res) => {
  try {
    const { username } = req.body;
    const requesterId = req.user.userId;

    if (!username) {
      return res.status(400).json({ message: 'Username is required' });
    }

    if (username === req.user.username) {
      return res.status(400).json({ message: 'You cannot add yourself as a friend' });
    }

    // 尋找目標用戶
    const recipient = await User.findOne({ username });
    if (!recipient) {
      return res.status(404).json({ message: 'User not found' });
    }

    // 檢查是否已經有關係紀錄
    const existingFriendship = await Friendship.findOne({
      $or: [
        { requester: requesterId, recipient: recipient._id },
        { requester: recipient._id, recipient: requesterId }
      ]
    });

    if (existingFriendship) {
      return res.status(400).json({ message: `Friendship status is already: ${existingFriendship.status}` });
    }

    // 建立請求
    const friendship = new Friendship({
      requester: requesterId,
      recipient: recipient._id,
      status: 'pending'
    });

    await friendship.save();

    // 通知接收方有新的好友邀請
    const recipientSocketId = req.onlineUsers.get(recipient._id.toString());
    if (recipientSocketId) {
      req.io.to(recipientSocketId).emit('newFriendRequest', {
        id: friendship._id,
        from: req.user.username,
        status: 'pending'
      });
    }

    res.status(201).json({ message: 'Friend request sent successfully', friendship });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// 取得好友列表 (包含 accepted 和 blocked，前端會決定如何隱藏 blocked)
app.get('/api/friends', protect, async (req, res) => {
  try {
    const userId = req.user.userId;

    const friendships = await Friendship.find({
      $or: [{ requester: userId }, { recipient: userId }],
      status: { $in: ['accepted', 'blocked'] }
    }).populate('requester recipient', 'username identityPublicKey dhPublicKey');

    // 整理成對前端友善的格式
    const friends = friendships.map(f => {
      const isRequester = f.requester._id.toString() === userId;
      const friend = isRequester ? f.recipient : f.requester;
      return {
        id: friend._id,
        username: friend.username,
        identityPublicKey: friend.identityPublicKey,
        dhPublicKey: friend.dhPublicKey,
        status: 'offline', // 這裡可以之後接 WebSocket
        friendshipStatus: f.status,
        blockedBy: f.blockedBy ? f.blockedBy.toString() : null
      };
    });

    res.status(200).json(friends);
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// 取得待處理的請求 (incoming & outgoing)
app.get('/api/friends/requests', protect, async (req, res) => {
  try {
    const userId = req.user.userId;

    const pendingRequests = await Friendship.find({
      $or: [{ requester: userId }, { recipient: userId }],
      status: 'pending'
    }).populate('requester recipient', 'username');

    const requests = pendingRequests.map(f => {
      const isIncoming = f.recipient._id.toString() === userId;
      return {
        id: f._id, // 這是 Friendship 的 _id
        from: f.requester.username,
        to: f.recipient.username,
        status: f.status,
        type: isIncoming ? 'incoming' : 'outgoing'
      };
    });

    res.status(200).json(requests);
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// 回應好友請求 (accept / decline / cancel)
app.post('/api/friends/respond', protect, async (req, res) => {
  try {
    const { requestId, action } = req.body;
    const userId = req.user.userId;

    const friendship = await Friendship.findById(requestId);
    if (!friendship) {
      return res.status(404).json({ message: 'Request not found' });
    }

    if (action === 'accept') {
      // 只有接收方可以接受
      if (friendship.recipient.toString() !== userId) {
        return res.status(403).json({ message: 'Not authorized to accept this request' });
      }
      friendship.status = 'accepted';
      await friendship.save();

      // 通知發送方：請求已被接受 (並讓對方重新抓取好友列表)
      const requesterSocketId = req.onlineUsers.get(friendship.requester.toString());
      if (requesterSocketId) {
        req.io.to(requesterSocketId).emit('friendRequestAccepted', {
          requestId: friendship._id,
          recipientId: friendship.recipient,
          recipientUsername: req.user.username // 接收方的名字
        });
      }

      return res.status(200).json({ message: 'Friend request accepted' });
    } 
    
    if (action === 'decline' || action === 'cancel') {
      // 拒絕或取消，直接刪除紀錄方便未來再加
      // 只有相關當事人可以操作
      if (friendship.recipient.toString() !== userId && friendship.requester.toString() !== userId) {
        return res.status(403).json({ message: 'Not authorized' });
      }
      await Friendship.findByIdAndDelete(requestId);

      // 視情況通知另一方 (被拒絕或取消)
      const otherPartyId = friendship.requester.toString() === userId ? friendship.recipient.toString() : friendship.requester.toString();
      const otherSocketId = req.onlineUsers.get(otherPartyId);
      if (otherSocketId) {
        req.io.to(otherSocketId).emit('friendRequestRemoved', {
          requestId: friendship._id,
          action: action
        });
      }

      return res.status(200).json({ message: `Friend request ${action}d` });
    }

    res.status(400).json({ message: 'Invalid action' });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// 取得特定好友的公鑰資訊
app.get('/api/friends/:id/keys', protect, async (req, res) => {
  try {
    const friendId = req.params.id;
    const userId = req.user.userId;

    // 確認他們真的是好友
    const friendship = await Friendship.findOne({
      $or: [
        { requester: userId, recipient: friendId },
        { requester: friendId, recipient: userId }
      ],
      status: 'accepted'
    });

    if (!friendship) {
      return res.status(403).json({ message: 'Not authorized to access keys for this user' });
    }

    const friend = await User.findById(friendId).select('identityPublicKey dhPublicKey username');
    if (!friend) {
      return res.status(404).json({ message: 'Friend not found' });
    }

    res.status(200).json({
      username: friend.username,
      identityPublicKey: friend.identityPublicKey,
      dhPublicKey: friend.dhPublicKey
    });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// --- Messages API Routes ---

// 發送加密訊息
app.post('/api/messages', protect, async (req, res) => {
  try {
    const { recipientId, encryptedPayload, iv, ad } = req.body;
    const senderId = req.user.userId;

    if (!recipientId || !encryptedPayload || !iv || !ad) {
      return res.status(400).json({ message: 'Missing required message fields' });
    }

    // 檢查是否為好友關係
    const friendship = await Friendship.findOne({
      $or: [
        { requester: senderId, recipient: recipientId },
        { requester: recipientId, recipient: senderId }
      ],
      status: 'accepted'
    });

    if (!friendship) {
      return res.status(403).json({ message: 'You can only send messages to friends' });
    }

    // 儲存到 MessageQueue
    const message = new MessageQueue({
      sender: senderId,
      recipient: recipientId,
      encryptedPayload,
      iv,
      ad,
      status: 'sent',
      isRead: false
      // expireAt 不是必填，預設不帶
    });

    await message.save();

    // 如果對方在線，透過 Socket.io 推送通知 (要求對方去拉取未讀數量)
    const recipientSocketId = req.onlineUsers.get(recipientId);
    if (recipientSocketId) {
      req.io.to(recipientSocketId).emit('newMessageNotification', {
        senderId: senderId
      });
    }

    res.status(201).json({ message: 'Message sent successfully', messageId: message._id });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// 取得未讀訊息數量 (按寄件者分組)
app.get('/api/messages/unread-counts', protect, async (req, res) => {
  try {
    const userId = req.user.userId;

    // 聚合查詢：找出 recipient 是自己且 isRead 為 false 的訊息，依據 sender 分組計數
    const unreadCounts = await MessageQueue.aggregate([
      { 
        $match: { 
          recipient: new mongoose.Types.ObjectId(userId), 
          isRead: false 
        } 
      },
      { 
        $group: { 
          _id: '$sender', 
          count: { $sum: 1 } 
        } 
      }
    ]);

    // 將結果轉為較容易前端讀取的格式 { senderId: count }
    const result = {};
    unreadCounts.forEach(item => {
      result[item._id.toString()] = item.count;
    });

    res.status(200).json(result);
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// 取得最新的一條未讀訊息 (依照 createdAt 排序)
app.get('/api/messages/unread', protect, async (req, res) => {
  try {
    const userId = req.user.userId;

    const message = await MessageQueue.findOne({
      recipient: userId,
      isRead: false
    })
    .sort({ createdAt: 1 }) // 1 代表 ASC (最早的優先)，這樣才能依序處理
    .populate('sender', 'username');

    if (!message) {
      return res.status(200).json({ message: null }); // 沒有未讀訊息
    }

    res.status(200).json({ message });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// 標記訊息為已讀並更新狀態為 delivered
app.put('/api/messages/:id/status', protect, async (req, res) => {
  try {
    const messageId = req.params.id;
    const userId = req.user.userId;

    const message = await MessageQueue.findOne({ _id: messageId, recipient: userId });
    if (!message) {
      return res.status(404).json({ message: 'Message not found or unauthorized' });
    }

    message.isRead = true;
    message.status = 'delivered';
    await message.save();

    res.status(200).json({ message: 'Message status updated successfully' });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// --- Example Database Routes ---

// 1. Create a new example (Create)
app.post('/api/examples', async (req, res) => {
  try {
    const { name, email, age } = req.body;
    
    // create new example
    const newExample = new Example({
      name: name,
      email: email,
      age: age
    });

    // save to database
    const savedExample = await newExample.save();
    res.status(201).json(savedExample);
  } catch (error) {
    res.status(400).json({ message: error.message });
  }
});

// 2. Get all examples (Read)
app.get('/api/examples', async (req, res) => {
  try {
    const examples = await Example.find();
    res.status(200).json(examples);
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

server.listen(PORT, () => {
  console.log(`Server is running on http://localhost:${PORT}`);
});
