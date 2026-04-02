import { useState, useEffect } from 'react'
import AuthForm from './components/AuthForm'
import ChatLayout from './components/ChatLayout'

function App() {
  const [backendStatus, setBackendStatus] = useState('Loading...')
  const [dbStatus, setDbStatus] = useState('Loading...')
  const [isLoggedIn, setIsLoggedIn] = useState(false)

  const [currentUser, setCurrentUser] = useState(null);

  useEffect(() => {
    // 檢查後端狀態
    fetch('/api/status', {
      credentials: 'omit' // 狀態檢查不需要帶 cookie
    })
      .then((res) => res.json())
      .then((data) => {
        setBackendStatus(data.message)
        setDbStatus(data.dbStatus || 'Unknown')
      })
      .catch((err) => {
        console.error(err)
        setBackendStatus('Failed to connect to backend')
        setDbStatus('Failed to connect')
      })

    // 檢查登入狀態 (這裡暫時寫死，後續可接 checkAuth API)
    // 實際應用中可以在這裡打 API 確認 jwt cookie 是否有效
  }, [])

  const handleLoginSuccess = (userData) => {
    setCurrentUser(userData);
    setIsLoggedIn(true);
  };

  const handleLogout = () => {
    setIsLoggedIn(false);
    setCurrentUser(null);
    // 可呼叫後端 logout API 清除 cookie
    fetch('/api/auth/logout', { method: 'POST', credentials: 'include' }).catch(console.error);
  };

  // 如果已登入，顯示聊天介面
  if (isLoggedIn && currentUser) {
    return <ChatLayout currentUser={currentUser} onLogout={handleLogout} />
  }

  // 否則顯示登入/註冊畫面
  return (
    <div className="p-8 max-w-4xl mx-auto">
      <h1 className="text-3xl font-bold mb-6 text-center text-blue-600">Secure IM Tool</h1>
      
      <div className="mb-8 flex justify-center space-x-6 text-sm">
        <p className="bg-gray-100 px-3 py-1 rounded">
          Backend: <span className={`font-bold ${backendStatus.includes('Failed') ? 'text-red-500' : 'text-green-500'}`}>{backendStatus}</span>
        </p>
        <p className="bg-gray-100 px-3 py-1 rounded">
          Database: <span className={`font-bold ${dbStatus === 'Connected' ? 'text-green-500' : 'text-red-500'}`}>{dbStatus}</span>
        </p>
      </div>

      <hr className="my-8" />

      {/* 登入與註冊表單元件 */}
      <AuthForm onLoginSuccess={handleLoginSuccess} />

    </div>
  )
}

export default App
