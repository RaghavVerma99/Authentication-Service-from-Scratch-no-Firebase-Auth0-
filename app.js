import express from 'express';
import cookieParser from 'cookie-parser';
import { initDb } from './db.js';
import { rateLimit } from './middleware/rateLimit.js';
import { requireAuth } from './middleware/auth.js';
import * as authHandlers from './handlers/auth.js';

const app = express();
const PORT = process.env.PORT || 8080;

app.use(express.json());
app.use(cookieParser());


app.get('/health', (req, res) => {
  res.status(200).json({ status: 'healthy', timestamp: new Date() });
});

// Auth Routes (with rate-limiting to prevent brute force)
app.post('/api/register', rateLimit, authHandlers.register);
app.post('/api/login', rateLimit, authHandlers.login);
app.post('/api/refresh', authHandlers.refresh);
app.post('/api/logout', authHandlers.logout);

// Protected routes (secured by JWT auth middleware)
app.get('/api/profile', requireAuth, authHandlers.profile);

// Initialize DB and Start Server
async function startServer() {
  try {
    console.log('Initializing SQLite database...');
    await initDb();
    
    app.listen(PORT, () => {
      console.log(`Authentication service is running on port ${PORT}`);
    });
  } catch (err) {
    console.error('Failed to initialize database or start server:', err);
    process.exit(1);
  }
}

startServer();
