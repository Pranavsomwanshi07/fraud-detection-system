/**
 * routes/adminRoutes.js — Admin dashboard routes (protected)
 */
const express    = require('express');
const router     = express.Router();
const adminCtrl  = require('../controllers/adminController');
const { authenticate, authorize } = require('../middleware/authMiddleware');

// All admin routes require authentication + admin role
router.use(authenticate, authorize('admin'));

router.get('/stats',          adminCtrl.getDashboardStats);
router.get('/login-events',   adminCtrl.getLoginEvents);
router.get('/alerts',         adminCtrl.getAlerts);
router.patch('/alerts/:id',   adminCtrl.resolveAlert);
router.get('/users',          adminCtrl.getUsers);

module.exports = router;
