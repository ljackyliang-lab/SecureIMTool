# SecureIMTool

SecureIMTool is a secure Instant Messaging (IM) application. The project consists of both frontend and backend components, designed to provide end-to-end secure message transmission.

### Internal Encryption Logic & Security Mechanisms
The core security mechanisms of this project are executed entirely on the client-side (frontend), ensuring that the server cannot read plaintext user messages (i.e., **End-to-End Encryption E2EE**). The implementation primarily relies on `libsodium-wrappers` and the `Web Crypto API`:
- **Identity Authentication & Signature (Ed25519)**: Each user has an independent Ed25519 key pair used to digitally sign outbound messages, preventing message forgery or tampering.
- **Key Exchange (X25519)**: Utilizing the X25519 Elliptic-Curve Diffie-Hellman (ECDH) algorithm, both parties securely compute a Shared Secret locally by exchanging public keys.
- **Message Encryption (AES-256-GCM)**: Using the computed shared secret alongside the Web Crypto API's AES-GCM for Authenticated Encryption with Associated Data (AEAD). This ensures message confidentiality while simultaneously verifying data integrity.
- **Anti-Replay Attack Protection**: Incorporates an incremental Message Counter to verify the order of incoming messages, preventing malicious attackers from intercepting and replaying old messages.
- **Key & Data Storage**: Users' private keys, shared secrets, and plaintext chat histories are securely stored in the browser's IndexedDB and are never uploaded to the server.

## Project Structure

- **`frontend/`**: The frontend application, built with React and Vite. It includes the user interface, chat layout, and client-side encryption logic.
- **`backend/`**: The backend service, built with Node.js. It is responsible for user management, maintaining friendship relations, message routing, and queue management.

## Quick Start

### Prerequisites
- [Node.js](https://nodejs.org/) is required.

### Backend Setup Guide
1. Navigate to the `backend` directory:
   ```bash
   cd backend
   ```
2. Install dependencies:
   ```bash
   npm install
   ```
3. Start the backend server:
   ```bash
   npm start
   # Or use node server.js
   ```

### Frontend Setup Guide
1. Navigate to the `frontend` directory:
   ```bash
   cd frontend
   ```
2. Install dependencies:
   ```bash
   npm install
   ```
3. Start the frontend development server:
   ```bash
   npm run dev
   ```

## Key Features
- User Registration & Authentication
- Friendship Management
- Secure Instant Messaging (featuring End-to-End Encryption)
