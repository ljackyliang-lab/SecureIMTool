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
