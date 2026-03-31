/**
 * routes/authRoutes.js — Authentication routes
 */
const express  = require('express');
const router   = express.Router();
const authCtrl = require('../controllers/authController');
const { authenticate }            = require('../middleware/authMiddleware');
const { loginLimiter, registerLimiter, otpLimiter } = require('../middleware/rateLimiter');
const { body, validationResult }  = require('express-validator');

// ── Validation Middleware ──────────────────────────────────
const validateRegister = [
  body('username').trim().isLength({ min: 3, max: 30 }).withMessage('Username must be 3–30 characters'),
  body('email').isEmail().normalizeEmail().withMessage('Valid email required'),
  body('password').isLength({ min: 8 }).withMessage('Password must be at least 8 characters'),
  (req, res, next) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ success: false, errors: errors.array() });
    next();
  },
];

const validateLogin = [
  body('username').trim().notEmpty().withMessage('Username/email required'),
  body('password').notEmpty().withMessage('Password required'),
  (req, res, next) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ success: false, errors: errors.array() });
    next();
  },
];

// ── Routes ─────────────────────────────────────────────────
router.post('/register', registerLimiter, validateRegister, authCtrl.register);
router.post('/login',    loginLimiter,    validateLogin,    authCtrl.login);
router.post('/verify-otp', otpLimiter, authCtrl.verifyOTP);
router.post('/logout',   authenticate,  authCtrl.logout);
router.get('/me',        authenticate,  authCtrl.getMe);

module.exports = router;
