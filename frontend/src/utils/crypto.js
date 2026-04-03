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

// 將 Hex 轉為 Uint8Array 的輔助函數 (不依賴 libsodium)
const hexToBytes = (hex) => {
  let bytes = new Uint8Array(Math.ceil(hex.length / 2));
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
  }
  return bytes;
};

// 將 Uint8Array 轉為 Hex 的輔助函數
const bytesToHex = (bytes) => {
  return Array.from(bytes)
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
};

// 使用 Web Crypto API 的 AES-GCM 進行 AEAD 加密訊息
export const encryptMessageAEAD = async (messageText, sharedSecretHex, additionalDataText) => {
  try {
    const encoder = new TextEncoder();
    const messageBytes = encoder.encode(messageText);
    const adBytes = encoder.encode(additionalDataText);
    
    // 將 libsodium 算出的 sharedSecretHex 轉為 Bytes
    const sharedSecretBytes = hexToBytes(sharedSecretHex);
    
    // AES-256 需要剛好 32 bytes (256 bits) 的 key，使用 Web Crypto 導入
    const cryptoKey = await window.crypto.subtle.importKey(
      "raw",
      sharedSecretBytes.slice(0, 32), // 確保剛好 32 bytes
      { name: "AES-GCM" },
      false,
      ["encrypt"]
    );
    
    // 產生隨機 IV (nonce) - AES-GCM 推薦 12 bytes
    const iv = window.crypto.getRandomValues(new Uint8Array(12));
    
    // 進行 AES-GCM 加密，返回的 encryptedBuffer 會包含 Ciphertext 和 Auth Tag (附加在最後 16 bytes)
    const encryptedBuffer = await window.crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: iv,
        additionalData: adBytes,
        tagLength: 128 // 128 bits = 16 bytes auth tag
      },
      cryptoKey,
      messageBytes
    );

    const encryptedBytes = new Uint8Array(encryptedBuffer);

    return {
      encryptedPayload: bytesToHex(encryptedBytes), // 包含了密文和 Auth Tag
      iv: bytesToHex(iv), // AES-GCM 使用 iv 而不是 nonce 命名，但概念相同
      ad: additionalDataText // 原始 AD 文字，直接隨密文傳給伺服器
    };
  } catch (error) {
    console.error('AES-GCM encryption error:', error);
    return null;
  }
};

// 使用 Web Crypto API 的 AES-GCM 進行 AEAD 解密訊息
export const decryptMessageAEAD = async (encryptedPayloadHex, sharedSecretHex, ivHex, additionalDataText) => {
  try {
    const encoder = new TextEncoder();
    const adBytes = encoder.encode(additionalDataText);
    
    const sharedSecretBytes = hexToBytes(sharedSecretHex);
    const encryptedBytes = hexToBytes(encryptedPayloadHex);
    const iv = hexToBytes(ivHex);
    
    // AES-256 需要剛好 32 bytes (256 bits) 的 key
    const cryptoKey = await window.crypto.subtle.importKey(
      "raw",
      sharedSecretBytes.slice(0, 32),
      { name: "AES-GCM" },
      false,
      ["decrypt"]
    );
    
    // 進行 AES-GCM 解密，如果 Tag 驗證失敗 (或 AAD 被修改)，subtle.decrypt 會直接拋出例外
    const decryptedBuffer = await window.crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: iv,
        additionalData: adBytes,
        tagLength: 128
      },
      cryptoKey,
      encryptedBytes
    );

    const decoder = new TextDecoder();
    return decoder.decode(decryptedBuffer);
  } catch (error) {
    // 驗證失敗 (包含 Tag 不符、密文被竄改、共享密鑰不一致) 都會進入這裡
    console.error('AES-GCM decryption/verification failed:', error);
    return null; // 回傳 null 讓外部判斷驗證失敗
  }
};

// 取得目前的發送訊息 Counter，若無則預設為 0
export const getMessageCounter = async (myUsername, friendUsername) => {
  const storageKey = `msg_counter_${myUsername}_${friendUsername}`;
  const counter = await get(storageKey);
  // 如果尚未設定過 (null/undefined)，回傳 0；否則解析為數字 (即使是 '0' 也會正確解析為 0)
  return counter !== undefined && counter !== null ? parseInt(counter, 10) : 0;
};

// 遞增並儲存發送訊息 Counter
export const incrementMessageCounter = async (myUsername, friendUsername) => {
  const storageKey = `msg_counter_${myUsername}_${friendUsername}`;
  const currentCounter = await getMessageCounter(myUsername, friendUsername);
  const nextCounter = currentCounter + 1;
  await set(storageKey, nextCounter);
  return nextCounter;
};

// 取得接收訊息 Counter (對方發過來的)，用以防範重放攻擊 (Replay Attack)
export const getReceivedMessageCounter = async (myUsername, friendUsername) => {
  const storageKey = `recv_msg_counter_${myUsername}_${friendUsername}`;
  const counter = await get(storageKey);
  // 如果尚未設定過 (null/undefined)，回傳 -1，這樣第一筆訊息 (0) 才能大於 -1
  return counter !== undefined && counter !== null ? parseInt(counter, 10) : -1;
};

// 更新接收訊息 Counter
export const updateReceivedMessageCounter = async (myUsername, friendUsername, newCounter) => {
  const storageKey = `recv_msg_counter_${myUsername}_${friendUsername}`;
  await set(storageKey, parseInt(newCounter, 10));
};

// 儲存明文訊息到本地 IndexedDB
export const saveMessageToLocal = async (myUsername, friendUsername, messageData) => {
  const storageKey = `chat_history_${myUsername}_${friendUsername}`;
  const history = await get(storageKey) || [];
  
  // messageData 結構範例: { id: string, sender: string, content: string, time: string }
  history.push(messageData);
  await set(storageKey, history);
  return history;
};

// 取得與特定好友的歷史訊息
export const getLocalMessages = async (myUsername, friendUsername) => {
  const storageKey = `chat_history_${myUsername}_${friendUsername}`;
  return await get(storageKey) || [];
};
