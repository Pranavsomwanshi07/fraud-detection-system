/**
 * ============================================================
 * middleware/rateLimiter.js
 * ============================================================
 * Rate limiting middleware to prevent brute-force attacks.
 * Uses express-rate-limit with different limits per route type.
 */

const rateLimit = require('express-rate-limit');

// ── Login Rate Limiter (strict) ────────────────────────────
// Max 10 login attempts per 15 minutes per IP
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 10,
  message: {
    success: false,
    message: 'Too many login attempts from this IP. Please try again in 15 minutes.',
    code:    'RATE_LIMIT_EXCEEDED',
  },
  standardHeaders: true,
  legacyHeaders:   false,
  // Skip rate limiting for admin IPs (optional, configure in .env)
  skip: (req) => {
    const whitelistedIPs = (process.env.RATE_LIMIT_WHITELIST || '').split(',');
    return whitelistedIPs.includes(req.ip);
  },
});

// ── Registration Rate Limiter ──────────────────────────────
// Max 5 registrations per hour per IP (prevent account farming)
const registerLimiter = rateLimit({
  windowMs: 60 * 60 * 1000, // 1 hour
  max: 5,
  message: {
    success: false,
    message: 'Too many registration attempts. Please try again later.',
  },
});

// ── OTP Rate Limiter ───────────────────────────────────────
// Max 5 OTP requests per 15 minutes
const otpLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  message: {
    success: false,
    message: 'Too many OTP requests. Please wait before requesting a new code.',
  },
});

// ── API General Limiter ────────────────────────────────────
const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 200,
  message: { success: false, message: 'Too many requests. Please slow down.' },
});

module.exports = { loginLimiter, registerLimiter, otpLimiter, apiLimiter };
