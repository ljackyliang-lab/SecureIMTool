import { useState } from 'react';
import { ensureIdentityKeys } from '../utils/crypto';

function AuthForm({ onLoginSuccess }) {
  const [isLogin, setIsLogin] = useState(true);
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [totpCode, setTotpCode] = useState(''); // 新增 TOTP 輸入狀態
  const [message, setMessage] = useState('');
  const [loading, setLoading] = useState(false);
  const [totpSecret, setTotpSecret] = useState(''); // 新增：用來儲存註冊成功回傳的 TOTP 密鑰

  const handleSubmit = async (e) => {
    e.preventDefault();
    setLoading(true);
    setMessage('');

    const endpoint = isLogin ? '/api/auth/login' : '/api/auth/register';
    
    // 根據是登入還是註冊，準備不同的請求資料
    const payload = { username, password };
    if (isLogin) {
      payload.totpCode = totpCode;
    }

    try {
      const response = await fetch(endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(payload),
      });

      const data = await response.json();

      if (response.ok) {
        if (!isLogin) {
          // 註冊成功，顯示 TOTP 密鑰畫面
          setMessage('Registration successful!');
          setTotpSecret(data.otpSecret);
          
          // 在註冊時，預先生成好公鑰，但先不上傳 (因為註冊 API 還沒有返回 JWT，後續要上傳會 401)
          try {
            await ensureIdentityKeys(data.username);
          } catch (cryptoErr) {
            console.error('Error generating keys during registration:', cryptoErr);
          }
          
        } else {
          // 登入成功
          setMessage(`Success: ${data.message}`);
          
          if (onLoginSuccess) {
            // 延遲上傳公鑰：我們將登入成功的 userData 傳遞給上層，
            // 讓 ChatLayout 在確定 Cookie 生效並渲染後再去處理公鑰上傳
            onLoginSuccess(data);
          }
        }
      } else {
        setMessage(`Error: ${data.message}`);
      }
    } catch (err) {
      console.error(err);
      setMessage('Network error. Please try again.');
    } finally {
      setLoading(false);
    }
  };

  // 當使用者確認已經保存好 TOTP 密鑰後，切換回登入畫面
  const handleConfirmTotp = () => {
    setTotpSecret('');
    setIsLogin(true);
    setPassword('');
    setTotpCode(''); // 清空 TOTP 輸入框
    setMessage('Please login with your new account and OTP code.');
  };

  // 如果有 TOTP 密鑰，顯示密鑰畫面
  if (totpSecret) {
    return (
      <div className="w-full max-w-md mx-auto mt-10">
        <div className="bg-white shadow-md rounded px-8 pt-6 pb-8 mb-4 border border-green-200">
          <h2 className="text-2xl font-bold mb-4 text-center text-green-600">
            Registration Successful!
          </h2>
          <div className="mb-6 p-4 bg-yellow-50 border-l-4 border-yellow-400 text-yellow-800">
            <p className="font-bold mb-2">Important: Save your TOTP Secret</p>
            <p className="text-sm mb-4">
              Please save the following secret key.
            </p>
            <div className="bg-white p-3 rounded border text-center font-mono text-lg tracking-widest break-all">
              {totpSecret}
            </div>
          </div>
          <button
            onClick={handleConfirmTotp}
            className="w-full bg-green-500 hover:bg-green-600 text-white font-bold py-2 px-4 rounded focus:outline-none focus:shadow-outline transition-colors"
          >
            I have saved the secret key
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="w-full max-w-md mx-auto mt-10">
      <form onSubmit={handleSubmit} className="bg-white shadow-md rounded px-8 pt-6 pb-8 mb-4 border border-gray-200">
        <h2 className="text-2xl font-bold mb-6 text-center text-gray-800">
          {isLogin ? 'Login' : 'Register'}
        </h2>
        
        <div className="mb-4">
          <label className="block text-gray-700 text-sm font-bold mb-2" htmlFor="username">
            Username
          </label>
          <input
            className="shadow appearance-none border rounded w-full py-2 px-3 text-gray-700 leading-tight focus:outline-none focus:ring-2 focus:ring-blue-400"
            id="username"
            type="text"
            placeholder="Username"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            required
          />
        </div>
        
        <div className="mb-6">
          <label className="block text-gray-700 text-sm font-bold mb-2" htmlFor="password">
            Password
          </label>
          <input
            className="shadow appearance-none border rounded w-full py-2 px-3 text-gray-700 leading-tight focus:outline-none focus:ring-2 focus:ring-blue-400"
            id="password"
            type="password"
            placeholder="******************"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            required
          />
        </div>

        {/* 只有在登入模式時才顯示 TOTP 欄位 */}
        {isLogin && (
          <div className="mb-6">
            <label className="block text-gray-700 text-sm font-bold mb-2" htmlFor="totpCode">
              OTP Code (TOTP)
            </label>
            <input
              className="shadow appearance-none border rounded w-full py-2 px-3 text-gray-700 leading-tight focus:outline-none focus:ring-2 focus:ring-blue-400"
              id="totpCode"
              type="text"
              inputMode="numeric"
              pattern="[0-9]*"
              maxLength="6"
              placeholder="123456"
              value={totpCode}
              onChange={(e) => setTotpCode(e.target.value)}
              required
            />
          </div>
        )}

        {message && (
          <div className={`mb-4 text-sm font-bold ${message.includes('Error') ? 'text-red-500' : 'text-green-500'}`}>
            {message}
          </div>
        )}

        <div className="flex items-center justify-between">
          <button
            className={`bg-blue-500 hover:bg-blue-700 text-white font-bold py-2 px-4 rounded focus:outline-none focus:shadow-outline transition-colors ${loading ? 'opacity-50 cursor-not-allowed' : ''}`}
            type="submit"
            disabled={loading}
          >
            {loading ? 'Processing...' : (isLogin ? 'Sign In' : 'Sign Up')}
          </button>
          
          <button
            type="button"
            onClick={() => {
              setIsLogin(!isLogin);
              setMessage('');
            }}
            className="inline-block align-baseline font-bold text-sm text-blue-500 hover:text-blue-800"
          >
            {isLogin ? 'Need an account?' : 'Already have one?'}
          </button>
        </div>
      </form>
    </div>
  );
}

export default AuthForm;
