import { useState, useEffect } from 'react'
import AuthForm from './components/AuthForm'

function App() {
  const [backendStatus, setBackendStatus] = useState('Loading...')
  const [dbStatus, setDbStatus] = useState('Loading...')

  useEffect(() => {
    fetch('/api/status')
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
  }, [])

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
      <AuthForm />

    </div>
  )
}

export default App
