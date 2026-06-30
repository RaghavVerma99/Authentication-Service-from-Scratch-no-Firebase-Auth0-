import sqlite3 from 'sqlite3';

// Enable verbose mode to catch trace logs in development
const sqlite = sqlite3.verbose();
const db = new sqlite.Database('./auth.db');

export function initDb() {
  return new Promise((resolve, reject) => {
    db.serialize(() => {
      db.run(`
        CREATE TABLE IF NOT EXISTS users (
          id TEXT PRIMARY KEY,
          email TEXT UNIQUE NOT NULL,
          password_hash TEXT NOT NULL,
          created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
      `, (err) => {
        if (err) return reject(err);
      });

      db.run(`
        CREATE TABLE IF NOT EXISTS sessions (
          token TEXT PRIMARY KEY,
          user_id TEXT NOT NULL,
          expires_at DATETIME NOT NULL,
          revoked INTEGER DEFAULT 0,
          replaced_by TEXT DEFAULT '',
          FOREIGN KEY(user_id) REFERENCES users(id)
        );
      `, (err) => {
        if (err) return reject(err);
        resolve();
      });
    });
  });
}

export function createUser(id, email, passwordHash) {
  return new Promise((resolve, reject) => {
    const stmt = db.prepare('INSERT INTO users (id, email, password_hash) VALUES (?, ?, ?)');
    stmt.run(id, email, passwordHash, (err) => {
      if (err) return reject(err);
      resolve();
    });
    stmt.finalize();
  });
}

export function getUserByEmail(email) {
  return new Promise((resolve, reject) => {
    db.get('SELECT id, email, password_hash, created_at FROM users WHERE email = ?', [email], (err, row) => {
      if (err) return reject(err);
      resolve(row || null);
    });
  });
}

export function getUserById(id) {
  return new Promise((resolve, reject) => {
    db.get('SELECT id, email, password_hash, created_at FROM users WHERE id = ?', [id], (err, row) => {
      if (err) return reject(err);
      resolve(row || null);
    });
  });
}

export function createSession(token, userID, expiresAt) {
  return new Promise((resolve, reject) => {
    const stmt = db.prepare('INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)');
    stmt.run(token, userID, expiresAt.toISOString(), (err) => {
      if (err) return reject(err);
      resolve();
    });
    stmt.finalize();
  });
}

export function getSession(token) {
  return new Promise((resolve, reject) => {
    db.get('SELECT token, user_id, expires_at, revoked, replaced_by FROM sessions WHERE token = ?', [token], (err, row) => {
      if (err) return reject(err);
      if (!row) return resolve(null);
      resolve({
        token: row.token,
        userId: row.user_id,
        expiresAt: new Date(row.expires_at),
        revoked: row.revoked === 1,
        replacedBy: row.replaced_by
      });
    });
  });
}

export function revokeSession(token) {
  return new Promise((resolve, reject) => {
    db.run('UPDATE sessions SET revoked = 1 WHERE token = ?', [token], (err) => {
      if (err) return reject(err);
      resolve();
    });
  });
}

export function revokeAllUserSessions(userID) {
  return new Promise((resolve, reject) => {
    db.run('UPDATE sessions SET revoked = 1 WHERE user_id = ?', [userID], (err) => {
      if (err) return reject(err);
      resolve();
    });
  });
}

export function replaceSession(oldToken, newToken) {
  return new Promise((resolve, reject) => {
    db.run('UPDATE sessions SET revoked = 1, replaced_by = ? WHERE token = ?', [newToken, oldToken], (err) => {
      if (err) return reject(err);
      resolve();
    });
  });
}

// Graceful close helper
export function closeDb() {
  return new Promise((resolve, reject) => {
    db.close((err) => {
      if (err) return reject(err);
      resolve();
    });
  });
}
