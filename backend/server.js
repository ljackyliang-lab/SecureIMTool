const express = require('express');
const cors = require('cors');
const dotenv = require('dotenv');
const mongoose = require('mongoose');
const speakeasy = require('speakeasy');

dotenv.config();

const app = express();
const PORT = process.env.PORT || 3001;

// Middleware
app.use(cors());
app.use(express.json());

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

    // 建立新使用者 (密碼會在 pre-save hook 自動 hash)
    const user = await User.create({
      username,
      passwordHash: password, 
      otpSecret: otpSecret, // 將產生的密鑰存入資料庫
      // identityPublicKey 目前在 Model 中有預設值 ''
    });

    if (user) {
      res.status(201).json({
        _id: user._id,
        username: user.username,
        message: 'Registration successful',
        otpSecret: otpSecret // 將密鑰回傳給前端顯示
      });
    } else {
      res.status(400).json({ message: 'Invalid user data' });
    }
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// 登入 (Login)
app.post('/api/auth/login', async (req, res) => {
  try {
    const { username, password } = req.body;

    // 尋找使用者
    const user = await User.findOne({ username });

    // 檢查使用者是否存在，並驗證密碼
    if (user && (await user.matchPassword(password))) {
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
