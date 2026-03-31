/**
 * routes/alertRoutes.js
 */
const express = require('express');
const router  = express.Router();
const Alert   = require('../models/Alert');
const { authenticate } = require('../middleware/authMiddleware');

// User can see their own alerts
router.get('/', authenticate, async (req, res) => {
  try {
    const alerts = await Alert.find({ userId: req.user._id })
      .sort({ createdAt: -1 })
      .limit(10)
      .lean();
    res.json({ success: true, alerts });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Failed to fetch alerts.' });
  }
});

module.exports = router;
