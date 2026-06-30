import crypto from 'crypto';
import * as db from '../db.js';
import { hashPassword, verifyPassword } from '../utils/crypto.js';
import { generateAccessToken, generateSecureToken } from '../utils/jwt.js';

export async function register(req, res) {
  try {
    let { email, password } = req.body;
    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required' });
    }

    email = email.trim().toLowerCase();
    if (password.length < 8) {
      return res.status(400).json({ error: 'Password must be at least 8 characters long' });
    }

    const existingUser = await db.getUserByEmail(email);
    if (existingUser) {
      return res.status(409).json({ error: 'Email is already registered' });
    }

    const hashedPassword = await hashPassword(password);
    const userId = crypto.randomUUID();

    await db.createUser(userId, email, hashedPassword);

    return res.status(201).json({
      message: 'User registered successfully',
      user_id: userId
    });
  } catch (err) {
    console.error('Registration error:', err);
    return res.status(500).json({ error: 'Internal server error' });
  }
}

export async function login(req, res) {
  try {
    let { email, password } = req.body;
    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required' });
    }

    email = email.trim().toLowerCase();
    const user = await db.getUserByEmail(email);
    if (!user) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    const isValid = await verifyPassword(password, user.password_hash);
    if (!isValid) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    const accessToken = generateAccessToken(user);
    const refreshToken = generateSecureToken();

    const expiresAt = new Date();
    expiresAt.setDate(expiresAt.getDate() + 7); // 7 days expiration

    await db.createSession(refreshToken, user.id, expiresAt);

    res.cookie('refresh_token', refreshToken, {
      httpOnly: true,
      secure: false, // Set to true in production
      sameSite: 'strict',
      expires: expiresAt,
      path: '/api/refresh' // Restrict cookie to path
    });

    return res.status(200).json({
      access_token: accessToken,
      expires_in: 900 // 15 mins in seconds
    });
  } catch (err) {
    console.error('Login error:', err);
    return res.status(500).json({ error: 'Internal server error' });
  }
}

export async function refresh(req, res) {
  try {
    const token = req.cookies.refresh_token;
    if (!token) {
      return res.status(400).json({ error: 'Refresh token missing' });
    }

    const session = await db.getSession(token);
    if (!session) {
      return res.status(401).json({ error: 'Session not found' });
    }

    // Token Reuse / Compromise Detection:
    // If a client attempts to refresh using a token that is marked as revoked,
    // it implies it has already been rotated. This indicates potential session hijacking.
    // Action: Revoke all active sessions for this user ID immediately to secure the account.
    if (session.revoked) {
      await db.revokeAllUserSessions(session.userId);
      res.clearCookie('refresh_token', { path: '/api/refresh' });
      return res.status(403).json({
        error: 'Compromised token detected. All sessions have been revoked.'
      });
    }

    // Check expiry
    if (new Date() > session.expiresAt) {
      await db.revokeSession(token);
      res.clearCookie('refresh_token', { path: '/api/refresh' });
      return res.status(401).json({ error: 'Refresh token expired. Please log in again.' });
    }

    const user = await db.getUserById(session.userId);
    if (!user) {
      return res.status(401).json({ error: 'User no longer exists' });
    }

    // Rotate token
    const newAccessToken = generateAccessToken(user);
    const newRefreshToken = generateSecureToken();

    const expiresAt = new Date();
    expiresAt.setDate(expiresAt.getDate() + 7);

    // Save new session
    await db.createSession(newRefreshToken, user.id, expiresAt);

    // Revoke old session and link to the new token
    await db.replaceSession(token, newRefreshToken);

    res.cookie('refresh_token', newRefreshToken, {
      httpOnly: true,
      secure: false, // Set to true in production
      sameSite: 'strict',
      expires: expiresAt,
      path: '/api/refresh'
    });

    return res.status(200).json({
      access_token: newAccessToken,
      expires_in: 900
    });
  } catch (err) {
    console.error('Refresh error:', err);
    return res.status(500).json({ error: 'Internal server error' });
  }
}

export async function logout(req, res) {
  try {
    const token = req.cookies.refresh_token;
    if (token) {
      await db.revokeSession(token);
    }

    res.clearCookie('refresh_token', { path: '/api/refresh' });
    return res.status(200).json({ message: 'Logged out successfully' });
  } catch (err) {
    console.error('Logout error:', err);
    return res.status(500).json({ error: 'Internal server error' });
  }
}

export async function profile(req, res) {
  try {
    const user = await db.getUserById(req.user.id);
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    return res.status(200).json({
      user_id: user.id,
      email: user.email,
      created_at: user.created_at
    });
  } catch (err) {
    console.error('Profile error:', err);
    return res.status(500).json({ error: 'Internal server error' });
  }
}
