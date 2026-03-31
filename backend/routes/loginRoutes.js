/**
 * routes/loginRoutes.js — User login history routes
 */
const express     = require('express');
const router      = express.Router();
const LoginEvent  = require('../models/LoginEvent');
const { authenticate } = require('../middleware/authMiddleware');

// Get current user's login history
router.get('/history', authenticate, async (req, res) => {
  try {
    const events = await LoginEvent.find({ userId: req.user._id })
      .sort({ loginTime: -1 })
      .limit(50)
      .lean();
    res.json({ success: true, events });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Failed to fetch login history.' });
  }
});

// Get current user's suspicious events
router.get('/suspicious', authenticate, async (req, res) => {
  try {
    const events = await LoginEvent.find({ userId: req.user._id, isSuspicious: true })
      .sort({ loginTime: -1 })
      .limit(20)
      .lean();
    res.json({ success: true, events });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Failed to fetch suspicious events.' });
  }
});

module.exports = router;


/**
 * routes/alertRoutes.js — Alert routes (separate file would be cleaner,
 * but included here for brevity)
 */
// (Alert routes are handled inside adminRoutes for admin, and login history
//  is the user-facing version. This file is a placeholder for future user alerts.)
