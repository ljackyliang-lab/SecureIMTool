import { useState, useEffect } from 'react';
import { io } from 'socket.io-client';
import { 
  ensureIdentityKeys, 
  signMessage, 
  getFriendKeys, 
  saveFriendKeys, 
  verifySignature, 
  hashKey, 
  computeAndSaveSharedSecret, 
  encryptMessageAEAD, 
  decryptMessageAEAD,
  getSharedSecret, 
  getMessageCounter, 
  incrementMessageCounter,
  getReceivedMessageCounter,
  updateReceivedMessageCounter,
  saveMessageToLocal,
  getLocalMessages
} from '../utils/crypto';

function ChatLayout({ currentUser, onLogout }) {
  const [activeFriend, setActiveFriend] = useState(null);
  const [activeFriendKeyHash, setActiveFriendKeyHash] = useState(null);
  const [showAddFriend, setShowAddFriend] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [activeTab, setActiveTab] = useState('chats'); // 'chats' or 'requests'
  
  // 真實資料狀態
  const [friends, setFriends] = useState([]);
  const [requests, setRequests] = useState([]);
  const [addFriendMessage, setAddFriendMessage] = useState('');
  const [onlineUsers, setOnlineUsers] = useState(new Set()); // 新增追蹤在線用戶的狀態
  const [unreadCounts, setUnreadCounts] = useState({}); // 追蹤未讀訊息數量 { friendId: count }
  const [messageInput, setMessageInput] = useState(''); // 追蹤輸入框的訊息
  const [currentChatMessages, setCurrentChatMessages] = useState([]); // 當前聊天室的歷史訊息

  // 載入好友列表
  const fetchFriends = async () => {
    try {
      const res = await fetch('/api/friends', { credentials: 'include' });
      if (res.ok) {
        const data = await res.json();
        setFriends(data);
      }
    } catch (err) {
      console.error('Failed to fetch friends:', err);
    }
  };

  // 載入請求列表
  const fetchRequests = async () => {
    try {
      const res = await fetch('/api/friends/requests', { credentials: 'include' });
      if (res.ok) {
        const data = await res.json();
        setRequests(data);
      }
    } catch (err) {
      console.error('Failed to fetch requests:', err);
    }
  };

  // 處理未讀訊息 (拉取 -> 解密 -> 更新 IndexedDB -> 標記已讀 -> 繼續拉取)
  const processUnreadMessages = async () => {
    // 防止同時多個 processUnreadMessages 互相干擾
    if (window.isProcessingUnread) return;
    window.isProcessingUnread = true;

    if (!currentUser?.username) {
      window.isProcessingUnread = false;
      return;
    }

    try {
      while (true) {
        // 1. 抓取最新一條未讀訊息
        const res = await fetch('/api/messages/unread', { credentials: 'include' });
        if (!res.ok) break;
        
        const data = await res.json();
        if (!data.message) {
          // 沒有未讀訊息了，結束迴圈
          break;
        }

        const msg = data.message;
        const senderUsername = msg.sender.username;

        console.log(`Processing unread message from ${senderUsername}...`);

        // 2. 取得共享密鑰
        const sharedSecretHex = await getSharedSecret(currentUser.username, senderUsername);
        if (!sharedSecretHex) {
          console.warn(`Shared secret for ${senderUsername} not found. Skipping message.`);
          break; // 缺少密鑰無法解密，中斷處理
        }

        // 3. 驗證與解密
        const decryptedText = await decryptMessageAEAD(
          msg.encryptedPayload,
          sharedSecretHex,
          msg.iv,
          msg.ad
        );

        if (!decryptedText) {
          console.error(`[Security Alert] Message decryption or tag verification failed for message from ${senderUsername}! Possible tampering or mismatched keys.`);
          alert(`Security Alert: A message from ${senderUsername} could not be verified. It might have been tampered with.`);
          break; // 驗證失敗，中斷處理以策安全
        }

        // 4. 解析 AAD 中的 Counter 並進行 Replay Attack 防禦檢查
        let incomingCounter = 0;
        const adParts = msg.ad.split(';');
        for (const part of adParts) {
          if (part.startsWith('counter:')) {
            incomingCounter = parseInt(part.split(':')[1], 10);
          }
        }

        const localCounter = await getReceivedMessageCounter(currentUser.username, senderUsername);
        
        // 只有當 localCounter 已經大於等於 0 (代表已經收過訊息) 且 incoming 真的比較小或等於時，才算是 Replay Attack
        // 避免在還沒建立通訊或第一次通訊時產生誤判
        if (localCounter >= 0 && incomingCounter <= localCounter) {
          console.error(`[Security Alert] Replay attack detected! Incoming counter (${incomingCounter}) is not greater than local counter (${localCounter}).`);
          alert(`Security Alert: Replay attack detected from ${senderUsername}!`);
          
          // 如果偵測到重放攻擊，為了避免無限迴圈，我們仍然要把這條問題訊息標記為已讀，然後再 break 中斷處理
          await fetch(`/api/messages/${msg._id}/status`, {
            method: 'PUT',
            credentials: 'include'
          });
          
          break; // 發現重放攻擊，中斷處理
        }

        // 5. 驗證通過，儲存解密後的訊息到 IndexedDB
        console.log(`[Success] Decrypted message from ${senderUsername}: ${decryptedText}`);
        const newMessage = {
          id: msg._id,
          sender: senderUsername,
          content: decryptedText,
          time: new Date(msg.createdAt || Date.now()).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
        };
        const updatedHistory = await saveMessageToLocal(currentUser.username, senderUsername, newMessage);
        
        // 無論是透過參數還是直接抓 state，只要畫面停在這個聊天對象上，就強制重新載入並刷新畫面
        // 為了避免 state closure 問題，透過 set 函數拿到最新的 activeFriend
        setActiveFriend((currentFriend) => {
          if (currentFriend && currentFriend.username === senderUsername) {
            // 直接用剛算出來的 updatedHistory 來更新
            setCurrentChatMessages(updatedHistory);
          }
          return currentFriend;
        });
        
        // 6. 更新本地的接收 Counter
        await updateReceivedMessageCounter(currentUser.username, senderUsername, incomingCounter);

        // 7. 通知後端標記已讀 (status: 'delivered')
        await fetch(`/api/messages/${msg._id}/status`, {
          method: 'PUT',
          credentials: 'include'
        });
        
        console.log(`Message ${msg._id} marked as delivered.`);
      }
    } catch (error) {
      console.error('Error processing unread messages:', error);
    } finally {
      // 處理結束，釋放鎖
      window.isProcessingUnread = false;
    }
  };

  // 取得未讀訊息數量
  const fetchUnreadCounts = async () => {
    try {
      const res = await fetch('/api/messages/unread-counts', { credentials: 'include' });
      if (res.ok) {
        const data = await res.json();
        setUnreadCounts(data);
      }
    } catch (err) {
      console.error('Failed to fetch unread counts:', err);
    }
  };

  // 發送好友請求
  const handleSendRequest = async () => {
    if (!searchQuery.trim()) return;
    setAddFriendMessage('');
    try {
      const res = await fetch('/api/friends/request', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ username: searchQuery })
      });
      const data = await res.json();
      if (res.ok) {
        setAddFriendMessage('Request sent successfully!');
        setSearchQuery('');
        fetchRequests(); // 刷新請求列表
      } else {
        setAddFriendMessage(`Error: ${data.message}`);
      }
    } catch (err) {
      console.error('Failed to send request:', err);
      setAddFriendMessage('Network error');
    }
  };

  // 回應請求 (accept / decline / cancel)
  const handleRespondRequest = async (requestId, action) => {
    try {
      const res = await fetch('/api/friends/respond', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ requestId, action })
      });
      if (res.ok) {
        fetchRequests(); // 刷新請求列表
        if (action === 'accept') {
          fetchFriends(); // 刷新好友列表
        }
      }
    } catch (err) {
      console.error('Failed to respond to request:', err);
    }
  };

  // 點擊好友開始聊天
  const handleFriendClick = async (friend) => {
    setActiveFriend(friend);
    setActiveFriendKeyHash(null); // 切換好友時先清空 hash
    
    // 如果該好友有未讀，點擊時清除未讀 (純前端預先清除，後端實際已讀邏輯稍後再補)
    if (unreadCounts[friend.id]) {
      setUnreadCounts(prev => {
        const newCounts = { ...prev };
        delete newCounts[friend.id];
        return newCounts;
      });
    }

    try {
      // 取得自己的金鑰對 (為了獲取自己的 dhPrivateKey)
      const { keypairData } = await ensureIdentityKeys(currentUser.username);

      // 1. 檢查 IndexedDB 是否有對方的 Identity Public Key
      let cachedKeys = await getFriendKeys(currentUser.username, friend.username);
      
      if (cachedKeys && cachedKeys.identityPublicKey) {
        console.log(`Found Identity Public Key for ${friend.username} in IndexedDB.`);
        const initialHash = await hashKey(cachedKeys.identityPublicKey);
        setActiveFriendKeyHash(initialHash);
        
        // 2. 向後端拿對方的 DH Public Key (無論有沒有都去拿最新的)
        const res = await fetch(`/api/friends/${friend.id}/keys`, { credentials: 'include' });
        if (res.ok) {
          const keysData = await res.json();
          
          if (keysData.dhPublicKey && keysData.dhPublicKey.signature) {
            // 3. 用本地的 Identity Public Key 驗證剛拿到的 DH Public Key 簽章
            let isValid = await verifySignature(
              keysData.dhPublicKey.publicKey, 
              keysData.dhPublicKey.signature, 
              cachedKeys.identityPublicKey
            );
            
            if (isValid) {
              console.log(`Successfully verified DH Public Key signature using cached Identity Key for ${friend.username}`);
              // 更新 IndexedDB
              await saveFriendKeys(currentUser.username, friend.username, {
                identityPublicKey: cachedKeys.identityPublicKey,
                dhPublicKey: keysData.dhPublicKey.publicKey
              });
              // 計算並儲存 Shared Secret
              await computeAndSaveSharedSecret(
                currentUser.username,
                friend.username,
                keypairData.dhPrivateKey,
                keysData.dhPublicKey.publicKey
              );
            } else {
              console.warn(`DH Key signature verification failed with cached Identity Key for ${friend.username}. Fetching Identity Key from server...`);
              
              // 4. 驗證不正確，去後端拿最新的 Identity Public Key 再次驗證
              // (因為 /api/friends/:id/keys 已經同時回傳了 identityPublicKey 和 dhPublicKey，直接用 keysData 裡的來驗)
              if (keysData.identityPublicKey) {
                isValid = await verifySignature(
                  keysData.dhPublicKey.publicKey,
                  keysData.dhPublicKey.signature,
                  keysData.identityPublicKey
                );
                
                if (isValid) {
                  console.log(`Successfully verified DH Public Key signature using SERVER Identity Key for ${friend.username}`);
                  alert(`Notice: ${friend.username} has changed their security keys.`);
                  // 更新 IndexedDB
                  await saveFriendKeys(currentUser.username, friend.username, {
                    identityPublicKey: keysData.identityPublicKey,
                    dhPublicKey: keysData.dhPublicKey.publicKey
                  });
                  const updatedHash = await hashKey(keysData.identityPublicKey);
                  setActiveFriendKeyHash(updatedHash);
                  
                  // 計算並儲存 Shared Secret
                  await computeAndSaveSharedSecret(
                    currentUser.username,
                    friend.username,
                    keypairData.dhPrivateKey,
                    keysData.dhPublicKey.publicKey
                  );
                } else {
                  // 5. 連後端的 Identity Public Key 都驗證不過
                  console.error(`CRITICAL: Invalid DH Public Key signature even with server Identity Key for ${friend.username}!`);
                  alert(`Security Warning: Could not verify identity of ${friend.username}. Chat is NOT secure.`);
                }
              }
            }
          }
        }
      } else {
        console.log(`No Identity Key for ${friend.username} found in IndexedDB. Fetching from server...`);
        // 本地完全沒有對方的公鑰，向後端發送請求取得所有公鑰
        const res = await fetch(`/api/friends/${friend.id}/keys`, { credentials: 'include' });
        
        if (res.ok) {
          const keysData = await res.json();
          
          if (keysData.identityPublicKey && keysData.dhPublicKey && keysData.dhPublicKey.signature) {
            const isValid = await verifySignature(
              keysData.dhPublicKey.publicKey, 
              keysData.dhPublicKey.signature, 
              keysData.identityPublicKey
            );
            
            if (isValid) {
              console.log(`Successfully verified DH Public Key signature using server Identity Key for ${friend.username}`);
              // 驗證成功，存入 IndexedDB
              await saveFriendKeys(currentUser.username, friend.username, {
                identityPublicKey: keysData.identityPublicKey,
                dhPublicKey: keysData.dhPublicKey.publicKey
              });
              const newHash = await hashKey(keysData.identityPublicKey);
              setActiveFriendKeyHash(newHash);
              
              // 計算並儲存 Shared Secret
              await computeAndSaveSharedSecret(
                currentUser.username,
                friend.username,
                keypairData.dhPrivateKey,
                keysData.dhPublicKey.publicKey
              );
            } else {
              console.error(`CRITICAL: Invalid DH Public Key signature for ${friend.username}!`);
              alert(`Security Warning: Could not verify identity of ${friend.username}. Chat is NOT secure.`);
            }
          }
        } else {
          console.error(`Failed to fetch keys for ${friend.username}`);
        }
      }
      
      // 載入與此好友的歷史訊息
      const history = await getLocalMessages(currentUser.username, friend.username);
      setCurrentChatMessages(history);
      
    } catch (err) {
      console.error('Error handling friend click:', err);
    }
  };

  // 發送訊息邏輯
  const handleSendMessage = async (e) => {
    e.preventDefault();
    if (!messageInput.trim() || !activeFriend) return;

    try {
      // 1. 從 IndexedDB 取出共享密鑰
      const sharedSecretHex = await getSharedSecret(currentUser.username, activeFriend.username);
      if (!sharedSecretHex) {
        alert("Cannot send message: Shared secret key not found. Please re-select the friend to negotiate keys.");
        return;
      }

      // 2. 取得目前的 Counter
      const counter = await getMessageCounter(currentUser.username, activeFriend.username);

      // 3. 準備附加資料 (AD)，包含 timestamp 與 counter
      const timestamp = Date.now().toString();
      const additionalData = `timestamp:${timestamp};counter:${counter}`;

      // 4. AEAD 加密訊息
      const encryptedData = await encryptMessageAEAD(messageInput, sharedSecretHex, additionalData);
      
      if (!encryptedData) {
        throw new Error("Encryption failed");
      }

      // 5. 呼叫後端 API 傳送
      const res = await fetch('/api/messages', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({
          recipientId: activeFriend.id,
          encryptedPayload: encryptedData.encryptedPayload,
          iv: encryptedData.iv,
          ad: encryptedData.ad
        })
      });

      if (res.ok) {
        // 發送成功後，遞增本地 Counter
        await incrementMessageCounter(currentUser.username, activeFriend.username);
        
        // 將明文訊息存入本地 IndexedDB 並更新 UI
        const newMessage = {
          id: Date.now().toString(),
          sender: currentUser.username,
          content: messageInput,
          time: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
        };
        
        const updatedHistory = await saveMessageToLocal(currentUser.username, activeFriend.username, newMessage);
        setCurrentChatMessages(updatedHistory);
        
        // 清空輸入框
        setMessageInput('');
        console.log(`Message sent securely! (Counter: ${counter})`);
      } else {
        const errorData = await res.json();
        console.error("Failed to send message:", errorData.message);
      }

    } catch (err) {
      console.error('Send message error:', err);
    }
  };

  // WebSocket Connection
  useEffect(() => {
    // 建立 Socket.io 連線 (會自動帶上 HttpOnly Cookie 進行認證)
    const socket = io('http://localhost:3001', {
      withCredentials: true
    });

    socket.on('connect', () => {
      console.log('Socket connected:', socket.id);
    });

    socket.on('connect_error', (err) => {
      console.error('Socket connection error:', err.message);
    });

    // --- 監聽好友系統即時事件 ---
    
    // 收到新的好友請求
    socket.on('newFriendRequest', (data) => {
      console.log('New friend request received:', data);
      // 重新拉取最新的請求列表
      fetchRequests();
    });

    // 請求被對方接受
    socket.on('friendRequestAccepted', (data) => {
      console.log('Friend request accepted by:', data.recipientUsername);
      // 重新拉取請求列表與好友列表
      fetchRequests();
      fetchFriends();
    });

    // 請求被對方拒絕或取消
    socket.on('friendRequestRemoved', (data) => {
      console.log('Friend request removed:', data.action);
      fetchRequests();
    });

    // 收到新訊息通知 (去更新未讀數量並嘗試解密)
    socket.on('newMessageNotification', (data) => {
      console.log('New message notification from:', data.senderId);
      
      // 更新未讀數量
      fetchUnreadCounts();
      
      // 觸發背景處理未讀訊息
      processUnreadMessages();
    });

    // --- 監聽在線狀態事件 ---

    // 收到初始的在線使用者列表
    socket.on('onlineUsersList', (userIds) => {
      setOnlineUsers(new Set(userIds));
    });

    // 收到使用者上線/下線通知
    socket.on('userStatusChange', ({ userId, status }) => {
      setOnlineUsers(prev => {
        const newSet = new Set(prev);
        if (status === 'online') {
          newSet.add(userId);
        } else {
          newSet.delete(userId);
        }
        return newSet;
      });
    });

    // 元件卸載時斷開連線
    return () => {
      socket.disconnect();
    };
  }, []); // 只需要在組件掛載時執行一次

  // 處理封鎖或刪除好友
  const handleFriendAction = async (friendId, action) => {
    if (!window.confirm(`Are you sure you want to ${action} this user?`)) return;
    
    try {
      const res = await fetch(`/api/friends/${friendId}/action`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ action })
      });
      
      if (res.ok) {
        if (activeFriend?.id === friendId) {
          setActiveFriend(null);
          setCurrentChatMessages([]);
        }
        fetchFriends(); // 重新拉取好友列表
      } else {
        const data = await res.json();
        alert(`Error: ${data.message}`);
      }
    } catch (err) {
      console.error(`Failed to ${action} friend:`, err);
    }
  };

  // 當成功進入聊天介面後，確保本地金鑰存在並上傳公鑰
  useEffect(() => {
    const initAndUploadKeys = async () => {
      try {
        if (!currentUser?.username) return;
        
        console.log('Initializing and uploading keys for:', currentUser.username);
        const { keypairData } = await ensureIdentityKeys(currentUser.username);
        
        // 使用 Identity Private Key 對 DH Public Key 進行數位簽章
        const dhPublicKeySignature = await signMessage(
          keypairData.dhPublicKey,
          keypairData.identityPrivateKey
        );
        
        const updateRes = await fetch('/api/auth/update-public-key', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          credentials: 'include',
          body: JSON.stringify({ 
            identityPublicKey: keypairData.identityPublicKey,
            dhPublicKeyPayload: {
              publicKey: keypairData.dhPublicKey,
              signature: dhPublicKeySignature
            }
          })
        });

        if (!updateRes.ok) {
          const updateData = await updateRes.json();
          console.error('Failed to upload secure keys:', updateData.message);
        } else {
          console.log('Successfully uploaded public keys to server.');
        }

        // 金鑰處理完後，載入好友與請求資料
        fetchFriends();
        fetchRequests();
        fetchUnreadCounts(); // 一併載入未讀訊息數
        
        // 登入完成、上傳公鑰後，主動檢查是否有離線時的未讀訊息
        processUnreadMessages();
      } catch (err) {
        console.error('Error during key initialization or upload:', err);
      }
    };

    initAndUploadKeys();
  }, [currentUser]);

  return (
    <div className="flex h-screen bg-gray-100 overflow-hidden">
      
      {/* 左側邊欄 */}
      <div className="w-80 bg-white border-r border-gray-200 flex flex-col">
        {/* 標頭 & 用戶資訊 */}
        <div className="p-4 border-b border-gray-200 bg-gray-50 flex justify-between items-center">
          <div className="font-bold text-lg text-gray-800">My Chat</div>
          <button 
            onClick={onLogout}
            className="text-sm text-red-500 hover:text-red-700"
          >
            Logout
          </button>
        </div>

        {/* 搜尋列 & 加好友按鈕 */}
        <div className="p-3 border-b border-gray-200 flex space-x-2">
          <input 
            type="text" 
            placeholder="Search friends..." 
            className="flex-1 px-3 py-1.5 bg-gray-100 rounded-md text-sm focus:outline-none focus:ring-2 focus:ring-blue-400"
          />
          <button 
            onClick={() => setShowAddFriend(true)}
            className="bg-blue-500 text-white p-1.5 rounded-md hover:bg-blue-600 transition-colors"
            title="Add Friend"
          >
            <svg xmlns="http://www.w3.org/2000/svg" className="h-5 w-5" viewBox="0 0 20 20" fill="currentColor">
              <path fillRule="evenodd" d="M10 3a1 1 0 011 1v5h5a1 1 0 110 2h-5v5a1 1 0 11-2 0v-5H4a1 1 0 110-2h5V4a1 1 0 011-1z" clipRule="evenodd" />
            </svg>
          </button>
        </div>

        {/* 頁籤切換 (聊天 / 請求) */}
        <div className="flex text-sm border-b border-gray-200">
          <button 
            className={`flex-1 py-2 text-center ${activeTab === 'chats' ? 'border-b-2 border-blue-500 font-semibold text-blue-600' : 'text-gray-500 hover:bg-gray-50'}`}
            onClick={() => setActiveTab('chats')}
          >
            Chats
          </button>
          <button 
            className={`flex-1 py-2 text-center ${activeTab === 'requests' ? 'border-b-2 border-blue-500 font-semibold text-blue-600' : 'text-gray-500 hover:bg-gray-50'}`}
            onClick={() => setActiveTab('requests')}
          >
            Requests {requests.filter(r => r.type === 'incoming').length > 0 && <span className="ml-1 bg-red-500 text-white text-xs px-1.5 rounded-full">{requests.filter(r => r.type === 'incoming').length}</span>}
          </button>
        </div>

        {/* 列表內容區 */}
        <div className="flex-1 overflow-y-auto">
          {activeTab === 'chats' && (
            <ul className="divide-y divide-gray-100">
              {friends.filter(f => f.friendshipStatus !== 'blocked').length === 0 && <p className="p-4 text-center text-gray-500 text-sm">No friends yet. Add some!</p>}
              {friends.filter(f => f.friendshipStatus !== 'blocked').map(friend => (
                <li 
                  key={friend.id} 
                  className={`p-3 hover:bg-gray-50 cursor-pointer transition-colors flex items-center ${activeFriend?.id === friend.id ? 'bg-blue-50 border-l-4 border-blue-500' : ''}`}
                  onClick={() => handleFriendClick(friend)}
                >
                  <div className="relative">
                    <div className="w-10 h-10 rounded-full bg-gradient-to-tr from-blue-400 to-indigo-500 flex items-center justify-center text-white font-bold">
                      {friend.username.charAt(0).toUpperCase()}
                    </div>
                    <span className={`absolute bottom-0 right-0 w-3 h-3 border-2 border-white rounded-full ${onlineUsers.has(friend.id) ? 'bg-green-500' : 'bg-gray-400'}`}></span>
                    {unreadCounts[friend.id] > 0 && (
                      <span className="absolute -top-1 -right-1 bg-red-500 text-white text-[10px] font-bold px-1.5 py-0.5 rounded-full">
                        {unreadCounts[friend.id]}
                      </span>
                    )}
                  </div>
                  <div className="ml-3">
                    <p className="font-medium text-gray-800">{friend.username}</p>
                    <p className="text-xs text-gray-500 truncate">Last message snippet...</p>
                  </div>
                </li>
              ))}
            </ul>
          )}

          {activeTab === 'requests' && (
            <div className="p-2 space-y-3">
              <div>
                <h4 className="text-xs font-semibold text-gray-500 uppercase tracking-wider mb-2 px-2">Incoming</h4>
                {requests.filter(r => r.type === 'incoming').length === 0 && <p className="px-2 text-xs text-gray-400">No incoming requests</p>}
                {requests.filter(r => r.type === 'incoming').map(req => (
                  <div key={req.id} className="bg-white border rounded-md p-3 mb-2 shadow-sm">
                    <p className="text-sm font-medium text-gray-800 mb-2">{req.from} wants to be friends</p>
                    <div className="flex space-x-2">
                      <button onClick={() => handleRespondRequest(req.id, 'accept')} className="flex-1 bg-blue-500 hover:bg-blue-600 text-white text-xs py-1.5 rounded transition-colors">Accept</button>
                      <button onClick={() => handleRespondRequest(req.id, 'decline')} className="flex-1 bg-gray-200 hover:bg-gray-300 text-gray-700 text-xs py-1.5 rounded transition-colors">Decline</button>
                    </div>
                  </div>
                ))}
              </div>
              <div>
                <h4 className="text-xs font-semibold text-gray-500 uppercase tracking-wider mb-2 px-2 mt-4">Outgoing</h4>
                {requests.filter(r => r.type === 'outgoing').length === 0 && <p className="px-2 text-xs text-gray-400">No outgoing requests</p>}
                {requests.filter(r => r.type === 'outgoing').map(req => (
                  <div key={req.id} className="bg-white border rounded-md p-3 mb-2 flex justify-between items-center shadow-sm">
                    <p className="text-sm text-gray-700">To: <span className="font-medium">{req.to}</span></p>
                    <button onClick={() => handleRespondRequest(req.id, 'cancel')} className="text-xs text-red-500 hover:text-red-700 font-medium">Cancel</button>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* 右側聊天對話區 */}
      <div className="flex-1 flex flex-col bg-white">
        {activeFriend ? (
          <>
            {/* 對話框標頭 */}
            <div className="h-16 border-b border-gray-200 flex items-center justify-between px-6 bg-white">
              <div className="flex items-center">
                <div className="w-10 h-10 rounded-full bg-gradient-to-tr from-blue-400 to-indigo-500 flex items-center justify-center text-white font-bold">
                  {activeFriend.username.charAt(0).toUpperCase()}
                </div>
                <div className="ml-3">
                  <div className="flex items-center space-x-2">
                    <h2 className="font-semibold text-gray-800">{activeFriend.username}</h2>
                    {activeFriendKeyHash && (
                      <span 
                        className="px-2 py-0.5 bg-gray-100 text-gray-500 text-xs rounded-full border border-gray-200 font-mono cursor-help"
                        title={`Identity Key Hash: ${activeFriendKeyHash}`}
                      >
                        ID: {activeFriendKeyHash.substring(0, 8)}...
                      </span>
                    )}
                  </div>
                  <p className="text-xs text-gray-500">{onlineUsers.has(activeFriend.id) ? 'Online' : 'Offline'}</p>
                </div>
              </div>
              
              {/* 好友操作選單 (封鎖/刪除) */}
              <div className="flex space-x-3">
                <button 
                  onClick={() => handleFriendAction(activeFriend.id, 'block')}
                  className="text-xs font-medium text-orange-500 hover:text-orange-600 transition-colors px-2 py-1 border border-orange-200 hover:bg-orange-50 rounded"
                  title="Block this user"
                >
                  Block
                </button>
                <button 
                  onClick={() => handleFriendAction(activeFriend.id, 'delete')}
                  className="text-xs font-medium text-red-500 hover:text-red-600 transition-colors px-2 py-1 border border-red-200 hover:bg-red-50 rounded"
                  title="Delete this friend"
                >
                  Delete
                </button>
              </div>
            </div>

            {/* 訊息列表區 */}
            <div className="flex-1 p-6 overflow-y-auto bg-gray-50 flex flex-col-reverse">
              <div className="space-y-4 flex flex-col justify-end">
                {currentChatMessages.map(msg => (
                  <div key={msg.id} className={`flex ${msg.sender === currentUser.username ? 'justify-end' : 'justify-start'}`}>
                    <div className={`max-w-xs lg:max-w-md px-4 py-2 rounded-2xl ${msg.sender === currentUser.username ? 'bg-blue-500 text-white rounded-br-none' : 'bg-white border border-gray-200 text-gray-800 rounded-bl-none shadow-sm'}`}>
                      <p className="text-sm break-words">{msg.content}</p>
                      <p className={`text-[10px] mt-1 text-right ${msg.sender === currentUser.username ? 'text-blue-100' : 'text-gray-400'}`}>
                        {msg.time}
                      </p>
                    </div>
                  </div>
                ))}
                {currentChatMessages.length === 0 && (
                  <div className="text-center text-gray-400 text-sm mt-10">
                    No messages yet. Start the conversation!
                  </div>
                )}
              </div>
            </div>

            {/* 輸入區 */}
            <div className="p-4 border-t border-gray-200 bg-white">
              <form onSubmit={handleSendMessage} className="flex items-center space-x-2">
                <button type="button" className="p-2 text-gray-400 hover:text-gray-600 transition-colors">
                  <svg xmlns="http://www.w3.org/2000/svg" className="h-6 w-6" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M15.172 7l-6.586 6.586a2 2 0 102.828 2.828l6.414-6.586a4 4 0 00-5.656-5.656l-6.415 6.585a6 6 0 108.486 8.486L20.5 13" />
                  </svg>
                </button>
                <input 
                  type="text" 
                  placeholder="Type a message..." 
                  value={messageInput}
                  onChange={(e) => setMessageInput(e.target.value)}
                  className="flex-1 bg-gray-100 border-transparent focus:bg-white focus:border-blue-400 focus:ring-0 rounded-full px-4 py-2 text-sm transition-colors"
                />
                <button type="submit" className="p-2 bg-blue-500 text-white rounded-full hover:bg-blue-600 transition-colors">
                  <svg xmlns="http://www.w3.org/2000/svg" className="h-5 w-5 ml-1" viewBox="0 0 20 20" fill="currentColor">
                    <path d="M10.894 2.553a1 1 0 00-1.788 0l-7 14a1 1 0 001.169 1.409l5-1.429A1 1 0 009 15.571V11a1 1 0 112 0v4.571a1 1 0 00.725.962l5 1.428a1 1 0 001.17-1.408l-7-14z" />
                  </svg>
                </button>
              </form>
            </div>
          </>
        ) : (
          /* 空白狀態 */
          <div className="flex-1 flex flex-col items-center justify-center bg-gray-50 text-gray-400">
            <svg xmlns="http://www.w3.org/2000/svg" className="h-20 w-20 mb-4 opacity-20" fill="none" viewBox="0 0 24 24" stroke="currentColor">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1} d="M8 12h.01M12 12h.01M16 12h.01M21 12c0 4.418-4.03 8-9 8a9.863 9.863 0 01-4.255-.949L3 20l1.395-3.72C3.512 15.042 3 13.574 3 12c0-4.418 4.03-8 9-8s9 3.582 9 8z" />
            </svg>
            <p className="text-lg font-medium">Select a chat to start messaging</p>
          </div>
        )}
      </div>

      {/* 加入好友 Modal */}
      {showAddFriend && (
        <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50">
          <div className="bg-white rounded-xl shadow-xl w-96 overflow-hidden">
            <div className="px-6 py-4 border-b border-gray-200 flex justify-between items-center">
              <h3 className="font-bold text-lg text-gray-800">Add Friend</h3>
              <button 
                onClick={() => setShowAddFriend(false)}
                className="text-gray-400 hover:text-gray-600"
              >
                <svg xmlns="http://www.w3.org/2000/svg" className="h-6 w-6" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M6 18L18 6M6 6l12 12" />
                </svg>
              </button>
            </div>
            <div className="p-6">
              <p className="text-sm text-gray-600 mb-4">Enter a username to send a friend request.</p>
              {addFriendMessage && (
                <p className={`text-sm mb-3 ${addFriendMessage.includes('Error') ? 'text-red-500' : 'text-green-500'}`}>
                  {addFriendMessage}
                </p>
              )}
              <div className="flex space-x-2">
                <input 
                  type="text" 
                  placeholder="Username" 
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  className="flex-1 border border-gray-300 rounded-md px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-blue-500 focus:border-transparent"
                />
                <button 
                  onClick={handleSendRequest}
                  className="bg-blue-500 hover:bg-blue-600 text-white px-4 py-2 rounded-md font-medium text-sm transition-colors"
                >
                  Send
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default ChatLayout;
