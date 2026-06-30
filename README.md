# Custom Auth Service from Scratch (Node.js + Express + SQLite)
### *Production-Grade Backend Authentication System*

This folder contains a from-scratch implementation of a stateless authentication service built in **Node.js** with **Express**. It avoids third-party providers (like Firebase or Auth0) and implements industry-standard security practices for SDE backend engineering.

---

## 🛠️ Tech Stack Selection & Justification

| Technology | Selection | Why this choice? |
| :--- | :--- | :--- |
| **Language & Framework** | **Node.js + Express** | The industry standard for lightweight, event-driven web servers. Offers high throughput for I/O-bound tasks. |
| **Database** | **SQLite (`sqlite3`)** | Light, serverless SQL database. Excellent for developing authentication tables without installing complex DB servers locally. |
| **Hashing Algorithm** | **Node.js Native `crypto.scrypt`** | Memory-hard password hashing algorithm built into Node.js. Avoids binary compilation errors (common with bcrypt/argon2 NPM packages on Windows) while maintaining top-tier cryptographic security. |
| **Auth Mechanism** | **JWT with Token Rotation** | Dual token strategy: Short-lived Access Token (JWT in JSON/Authorization Header) + Long-lived Refresh Token (stored in a secure, `HttpOnly`, `Secure`, `SameSite=Strict` cookie). |

---

## 📐 Architecture & Security Design

```mermaid
sequenceDiagram
    autonumber
    actor Client
    participant AuthAPI as Node/Express API
    participant DB as SQLite DB
    participant MemoryStore as Session Cache

    %% Registration
    rect rgb(240, 248, 255)
    Note over Client, DB: Registration Flow
    Client->>AuthAPI: POST /api/register (Email, Password)
    AuthAPI->>AuthAPI: Validate & Hash Password (scrypt)
    AuthAPI->>DB: INSERT User into database
    DB-->>AuthAPI: User Created Success
    AuthAPI-->>Client: 201 Created (Success JSON)
    end

    %% Login
    rect rgb(245, 255, 250)
    Note over Client, MemoryStore: Login Flow
    Client->>AuthAPI: POST /api/login (Email, Password)
    AuthAPI->>DB: Query User by Email
    DB-->>AuthAPI: User record (including hashed password)
    AuthAPI->>AuthAPI: Verify Password Hash (scrypt)
    AuthAPI->>AuthAPI: Generate Access Token (JWT, 15m) & Refresh Token (UUID, 7d)
    AuthAPI->>DB: Save Refresh Token
    AuthAPI-->>Client: Set HttpOnly Cookie (Refresh Token) & Response JSON (Access Token)
    end
```

---

## 🔒 Security Best Practices Implemented
1. **Password Hashing with Native Scrypt:** Built-in cryptographic hashing with a work factor that scales defensively.
2. **HttpOnly & Secure Cookies:** The Refresh Token is stored in a cookie with the `HttpOnly` flag (prevents XSS reading the token), `Secure` (only sent over HTTPS), and `SameSite=Strict` (mitigates CSRF).
3. **Short-Lived Access Tokens:** Access tokens expire in 15 minutes, limiting the window of exploitation if a token is intercepted.
4. **Token Blacklisting/Rotation:** Refreshing an access token yields a *new* refresh token, and the old one is immediately invalidated. If an old refresh token is reused, the entire session is flagged as compromised.
5. **Rate Limiting:** Protects the `/api/login` and `/api/register` endpoints from brute-force attacks using an IP-based token bucket rate limiter.

---

## 📁 Project Structure

```
auth-service/
├── db.js                   # SQLite DB initialization and database operations
├── app.js                  # Express server initialization, routing, and error handling
├── handlers/
│   └── auth.js             # HTTP Handlers (Register, Login, Refresh, Logout, Profile)
├── middleware/
│   ├── auth.js             # JWT verification middleware
│   └── rateLimit.js        # Token-bucket rate limiter middleware
├── utils/
│   ├── crypto.js           # Native scrypt hashing & verification helper functions
│   └── jwt.js              # JWT generation & verification helper functions
├── README.md               # Architecture and setup documentation
└── package.json            # NPM dependencies and scripts
```

---

## ⚡ API Spec

### 1. Register User
* **URL:** `/api/register`
* **Method:** `POST`
* **Body:**
```json
{
  "email": "user@example.com",
  "password": "StrongSecurePassword123!"
}
```
* **Response (201 Created):**
```json
{
  "message": "User registered successfully",
  "user_id": "123e4567-e89b-12d3-a456-426614174000"
}
```

### 2. Login User
* **URL:** `/api/login`
* **Method:** `POST`
* **Body:**
```json
{
  "email": "user@example.com",
  "password": "StrongSecurePassword123!"
}
```
* **Response (200 OK):**
  * **Headers:** `Set-Cookie: refresh_token=<uuid>; HttpOnly; Secure; SameSite=Strict; Path=/api/refresh`
  * **Body:**
  ```json
  {
    "access_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
    "expires_in": 900
  }
  ```

### 3. Refresh Access Token
* **URL:** `/api/refresh`
* **Method:** `POST`
* **Headers:** Send Cookie `refresh_token`
* **Response (200 OK):**
  * **Headers:** `Set-Cookie: refresh_token=<new_uuid>; HttpOnly; Secure; SameSite=Strict; Path=/api/refresh`
  * **Body:**
  ```json
  {
    "access_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
    "expires_in": 900
  }
  ```

### 4. Logout User
* **URL:** `/api/logout`
* **Method:** `POST`
* **Headers:** Send Cookie `refresh_token`
* **Response (200 OK):**
  * **Headers:** `Set-Cookie: refresh_token=; Max-Age=0; HttpOnly; Secure; SameSite=Strict`
  * **Body:**
  ```json
  {
    "message": "Logged out successfully"
  }
  ```

### 5. Protected Profile Route
* **URL:** `/api/profile`
* **Method:** `GET`
* **Headers:** `Authorization: Bearer <access_token>`
* **Response (200 OK):**
```json
{
  "user_id": "123e4567-e89b-12d3-a456-426614174000",
  "email": "user@example.com",
  "created_at": "2026-07-01T00:00:00Z"
}
```
