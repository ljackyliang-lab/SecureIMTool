require('dotenv').config();
const mongoose = require('mongoose');
const User = require('./models/User');

async function test() {
  await mongoose.connect(process.env.MONGODB_URI);
  console.log('Connected');
  
  const user = await User.findOne();
  if (user) {
    console.log('Old keys:', user.identityPublicKey);
    user.identityPublicKey = 'test_key_' + Date.now();
    user.dhPublicKey = { publicKey: 'test_dh', signature: 'test_sig' };
    await user.save();
    console.log('Saved');
    
    const user2 = await User.findById(user._id);
    console.log('New keys in DB:', user2.identityPublicKey);
  } else {
    console.log('No user found');
  }
  
  process.exit(0);
}
test();
