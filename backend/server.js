const express = require('express');
const cors = require('cors');
const dotenv = require('dotenv');
const mongoose = require('mongoose');
const speakeasy = require('speakeasy');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');

dotenv.config();

const app = express();
const PORT = process.env.PORT || 3001;

// Middleware
app.use(cors({
  origin: 'http://localhost:5173', // accept all route of frontend access backend
  credentials: true // accept frontend cookie request
}));
app.use(express.json());
app.use(cookieParser()); // parse Cookie to json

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
    const { identityPublicKey, dhPublicKey } = req.body;
    
    if (!identityPublicKey || !dhPublicKey) {
      return res.status(400).json({ message: 'Both Identity and DH public keys are required' });
    }

    const user = await User.findById(req.user.userId);
    if (!user) {
      return res.status(404).json({ message: 'User not found' });
    }

    user.identityPublicKey = identityPublicKey;
    user.dhPublicKey = dhPublicKey;
    await user.save();

    res.status(200).json({ message: 'Public keys updated successfully' });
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

app.listen(PORT, () => {
  console.log(`Server is running on http://localhost:${PORT}`);
});
