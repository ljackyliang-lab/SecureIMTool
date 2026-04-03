import _sodium from 'libsodium-wrappers';
import { get, set } from 'idb-keyval';

// 初始化 libsodium
let sodiumReady = false;
export const initSodium = async () => {
  if (!sodiumReady) {
    await _sodium.ready;
    sodiumReady = true;
  }
  return _sodium;
};

// 確保/產生 Ed25519 (Identity) 與 X25519 (DH) 金鑰對
export const ensureIdentityKeys = async (username) => {
  const sodium = await initSodium();
  
  // 使用 username 作為 key，確保不同使用者登入時不會覆蓋彼此的金鑰
  const storageKey = `identity_keypair_${username}`;
  
  // 嘗試從 IndexedDB 讀取已存在的金鑰對
  let keypairData = await get(storageKey);
  
  if (keypairData && keypairData.identityPublicKey && keypairData.dhPublicKey) {
    console.log('Found existing Identity and DH keypairs in IndexedDB');
    return { keypairData, isNew: false };
  }
  
  console.log('Generating new Ed25519 (Identity) and X25519 (DH) keypairs...');
  
  // 1. 產生新的 Ed25519 金鑰對 (用於簽章/驗證身分)
  const identityKeypair = sodium.crypto_sign_keypair();
  
  // 2. 獨立產生新的 X25519 金鑰對 (用於 DH 金鑰交換)
  const dhKeypair = sodium.crypto_box_keypair();
  
  // 將 Uint8Array 轉換為 Hex 字串以便儲存和傳輸
  keypairData = {
    identityPublicKey: sodium.to_hex(identityKeypair.publicKey),
    identityPrivateKey: sodium.to_hex(identityKeypair.privateKey),
    dhPublicKey: sodium.to_hex(dhKeypair.publicKey),
    dhPrivateKey: sodium.to_hex(dhKeypair.privateKey)
  };
  
  // 存入 IndexedDB
  await set(storageKey, keypairData);
  
  return { keypairData, isNew: true };
};

// 產生數位簽章：使用 Identity Private Key 對給定的訊息 (字串) 進行簽章
export const signMessage = async (messageHex, privateKeyHex) => {
  const sodium = await initSodium();
  
  // 將 Hex 字串轉換回 Uint8Array
  const messageBytes = sodium.from_hex(messageHex);
  const privateKeyBytes = sodium.from_hex(privateKeyHex);
  
  // 產生簽章 (回傳 Uint8Array)
  const signatureBytes = sodium.crypto_sign_detached(messageBytes, privateKeyBytes);
  
  // 轉成 Hex 字串方便傳輸
  return sodium.to_hex(signatureBytes);
};

// 取得對方的公鑰資料 (從 IndexedDB)
export const getFriendKeys = async (myUsername, friendUsername) => {
  const storageKey = `friend_keys_${myUsername}_${friendUsername}`;
  return await get(storageKey);
};

// 儲存對方的公鑰資料 (到 IndexedDB)
export const saveFriendKeys = async (myUsername, friendUsername, keysData) => {
  const storageKey = `friend_keys_${myUsername}_${friendUsername}`;
  await set(storageKey, keysData);
};

// 驗證數位簽章：使用對方的 Identity Public Key 來驗證訊息 (DH Public Key) 的簽章
export const verifySignature = async (messageHex, signatureHex, publicKeyHex) => {
  const sodium = await initSodium();
  
  try {
    const messageBytes = sodium.from_hex(messageHex);
    const signatureBytes = sodium.from_hex(signatureHex);
    const publicKeyBytes = sodium.from_hex(publicKeyHex);
    
    // crypto_sign_verify_detached 會在驗證成功時回傳 true，失敗時回傳 false
    return sodium.crypto_sign_verify_detached(signatureBytes, messageBytes, publicKeyBytes);
  } catch (error) {
    console.error('Signature verification error:', error);
    return false;
  }
};

// 計算 Public Key 的 Hash 值 (指紋) 以便顯示給用戶確認
export const hashKey = async (keyHex) => {
  const sodium = await initSodium();
  try {
    const keyBytes = sodium.from_hex(keyHex);
    // 使用 BLAKE2b 產生 32 bytes 的 hash
    const hashBytes = sodium.crypto_generichash(32, keyBytes);
    return sodium.to_hex(hashBytes);
  } catch (error) {
    console.error('Key hashing error:', error);
    return null;
  }
};

// 計算並儲存 Shared Secret Key
export const computeAndSaveSharedSecret = async (myUsername, friendUsername, myDhPrivateKeyHex, friendDhPublicKeyHex) => {
  const sodium = await initSodium();
  try {
    const myDhPrivateKeyBytes = sodium.from_hex(myDhPrivateKeyHex);
    const friendDhPublicKeyBytes = sodium.from_hex(friendDhPublicKeyHex);
    
    // 使用 crypto_box_beforenm 計算共享金鑰
    // 參數順序是 (對方公鑰, 自己私鑰)
    const sharedSecretBytes = sodium.crypto_box_beforenm(friendDhPublicKeyBytes, myDhPrivateKeyBytes);
    const sharedSecretHex = sodium.to_hex(sharedSecretBytes);
    
    // 存入 IndexedDB
    const storageKey = `shared_secret_${myUsername}_${friendUsername}`;
    await set(storageKey, sharedSecretHex);
    
    console.log(`Shared secret key for ${friendUsername} computed and saved.`);
    return sharedSecretHex;
  } catch (error) {
    console.error('Failed to compute shared secret:', error);
    return null;
  }
};

// 取得 Shared Secret Key
export const getSharedSecret = async (myUsername, friendUsername) => {
  const storageKey = `shared_secret_${myUsername}_${friendUsername}`;
  return await get(storageKey);
};
