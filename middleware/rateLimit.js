const visitors = new Map();

// Cleanup idle rate limiters every 10 minutes to prevent memory leak
setInterval(() => {
  const now = Date.now();
  for (const [ip, visitor] of visitors.entries()) {
    if (now - visitor.lastSeen > 20 * 60 * 1000) { // 20 minutes idle
      visitors.delete(ip);
    }
  }
}, 10 * 60 * 1000);

/**
 * Custom Token Bucket Rate Limiting Middleware.
 * Max: 5 requests, replenishment: 1 request/second.
 */
export function rateLimit(req, res, next) {
  const ip = req.ip || req.headers['x-forwarded-for'] || req.socket.remoteAddress;
  const now = Date.now();

  if (!visitors.has(ip)) {
    visitors.set(ip, {
      tokens: 5,
      lastRefilled: now,
      lastSeen: now
    });
  }

  const client = visitors.get(ip);
  client.lastSeen = now;

  // Replenish tokens based on time passed (1 token per 1000ms)
  const elapsed = now - client.lastRefilled;
  const tokensToAdd = Math.floor(elapsed / 1000);
  
  if (tokensToAdd > 0) {
    client.tokens = Math.min(5, client.tokens + tokensToAdd);
    client.lastRefilled = client.lastRefilled + (tokensToAdd * 1000);
  }

  if (client.tokens < 1) {
    return res.status(429).json({
      error: 'Too many requests. Please try again later.'
    });
  }

  client.tokens -= 1;
  next();
}
