import { verifyAccessToken } from '../utils/jwt.js';

/**
 * Middleware that validates the Access Token JWT.
 */
export function requireAuth(req, res, next) {
  const authHeader = req.headers['authorization'];
  if (!authHeader) {
    return res.status(401).json({ error: 'Authorization header required' });
  }

  const parts = authHeader.split(' ');
  if (parts.length !== 2 || parts[0].toLowerCase() !== 'bearer') {
    return res.status(401).json({ error: 'Authorization header must be Bearer <token>' });
  }

  const token = parts[1];

  try {
    const claims = verifyAccessToken(token);
    req.user = {
      id: claims.user_id,
      email: claims.email
    };
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Invalid or expired access token' });
  }
}
