import jwt from 'jsonwebtoken';
import crypto from 'crypto';

const JWT_SECRET = process.env.JWT_SECRET || 'super-secret-auth-key-change-in-production';

/**
 * Generate a short-lived Access Token (JWT).
 * @param {object} user 
 * @returns {string} JWT Token
 */
export function generateAccessToken(user) {
  return jwt.sign(
    { user_id: user.id, email: user.email },
    JWT_SECRET,
    { expiresIn: '15m' }
  );
}

/**
 * Verify a JWT Access Token.
 * @param {string} token 
 * @returns {object} Claims payload
 */
export function verifyAccessToken(token) {
  return jwt.verify(token, JWT_SECRET);
}

/**
 * Generate a cryptographically secure random token (UUID).
 * @returns {string} UUID
 */
export function generateSecureToken() {
  return crypto.randomUUID();
}
