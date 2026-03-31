/**
 * ============================================================
 * controllers/adminController.js
 * ============================================================
 * Admin dashboard endpoints: statistics, login events,
 * user management, and alert management.
 */

const User       = require('../models/User');
const LoginEvent = require('../models/LoginEvent');
const Alert      = require('../models/Alert');

// ── DASHBOARD STATISTICS ────────────────────────────────────
exports.getDashboardStats = async (req, res) => {
  try {
    const now         = new Date();
    const last24h     = new Date(now - 24 * 60 * 60 * 1000);
    const last7days   = new Date(now - 7 * 24 * 60 * 60 * 1000);
    const last30days  = new Date(now - 30 * 24 * 60 * 60 * 1000);

    const [
      totalUsers,
      totalLogins,
      suspiciousLogins,
      failedLogins,
      openAlerts,
      loginsToday,
      suspiciousToday,
    ] = await Promise.all([
      User.countDocuments({ role: 'user' }),
      LoginEvent.countDocuments(),
      LoginEvent.countDocuments({ isSuspicious: true }),
      LoginEvent.countDocuments({ status: 'failed' }),
      Alert.countDocuments({ status: 'open' }),
      LoginEvent.countDocuments({ loginTime: { $gte: last24h } }),
      LoginEvent.countDocuments({ isSuspicious: true, loginTime: { $gte: last24h } }),
    ]);

    // Risk score distribution
    const riskDistribution = await LoginEvent.aggregate([
      {
        $bucket: {
          groupBy: '$fraudScore',
          boundaries: [0, 20, 40, 60, 80, 101],
          default: 'Other',
          output: { count: { $sum: 1 } },
        },
      },
    ]);

    // Logins per day (last 7 days)
    const loginTrend = await LoginEvent.aggregate([
      { $match: { loginTime: { $gte: last7days } } },
      {
        $group: {
          _id: { $dateToString: { format: '%Y-%m-%d', date: '$loginTime' } },
          total:     { $sum: 1 },
          suspicious: { $sum: { $cond: ['$isSuspicious', 1, 0] } },
          failed:    { $sum: { $cond: [{ $eq: ['$status', 'failed'] }, 1, 0] } },
        },
      },
      { $sort: { _id: 1 } },
    ]);

    // Top countries
    const topCountries = await LoginEvent.aggregate([
      { $match: { loginTime: { $gte: last30days } } },
      { $group: { _id: '$location.country', count: { $sum: 1 } } },
      { $sort: { count: -1 } },
      { $limit: 10 },
    ]);

    // Hourly login distribution (for time-pattern chart)
    const hourlyDistribution = await LoginEvent.aggregate([
      { $group: { _id: '$loginHour', count: { $sum: 1 } } },
      { $sort: { _id: 1 } },
    ]);

    // Average fraud score
    const avgScoreResult = await LoginEvent.aggregate([
      { $group: { _id: null, avgScore: { $avg: '$fraudScore' } } },
    ]);
    const avgFraudScore = avgScoreResult[0]?.avgScore?.toFixed(1) || 0;

    res.json({
      success: true,
      stats: {
        totalUsers,
        totalLogins,
        suspiciousLogins,
        failedLogins,
        openAlerts,
        loginsToday,
        suspiciousToday,
        avgFraudScore,
        suspiciousRate: totalLogins > 0 ? ((suspiciousLogins / totalLogins) * 100).toFixed(1) : 0,
      },
      charts: {
        riskDistribution,
        loginTrend,
        topCountries,
        hourlyDistribution,
      },
    });
  } catch (error) {
    console.error('Dashboard stats error:', error);
    res.status(500).json({ success: false, message: 'Failed to load statistics.' });
  }
};

// ── LIST LOGIN EVENTS ───────────────────────────────────────
exports.getLoginEvents = async (req, res) => {
  try {
    const {
      page        = 1,
      limit       = 20,
      suspicious  = '',
      status      = '',
      userId      = '',
      search      = '',
    } = req.query;

    const filter = {};
    if (suspicious === 'true') filter.isSuspicious = true;
    if (status) filter.status = status;
    if (userId) filter.userId = userId;
    if (search) filter.username = { $regex: search, $options: 'i' };

    const skip  = (parseInt(page) - 1) * parseInt(limit);
    const total = await LoginEvent.countDocuments(filter);

    const events = await LoginEvent.find(filter)
      .sort({ loginTime: -1 })
      .skip(skip)
      .limit(parseInt(limit))
      .lean();

    res.json({
      success: true,
      events,
      pagination: {
        total,
        page:       parseInt(page),
        limit:      parseInt(limit),
        totalPages: Math.ceil(total / parseInt(limit)),
      },
    });
  } catch (error) {
    console.error('Login events error:', error);
    res.status(500).json({ success: false, message: 'Failed to fetch login events.' });
  }
};

// ── LIST ALERTS ─────────────────────────────────────────────
exports.getAlerts = async (req, res) => {
  try {
    const { page = 1, limit = 20, status = '' } = req.query;
    const filter = {};
    if (status) filter.status = status;

    const skip  = (parseInt(page) - 1) * parseInt(limit);
    const total = await Alert.countDocuments(filter);

    const alerts = await Alert.find(filter)
      .populate('userId', 'username email')
      .sort({ createdAt: -1 })
      .skip(skip)
      .limit(parseInt(limit))
      .lean();

    res.json({ success: true, alerts, pagination: { total, page: parseInt(page), limit: parseInt(limit), totalPages: Math.ceil(total / parseInt(limit)) } });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Failed to fetch alerts.' });
  }
};

// ── RESOLVE ALERT ───────────────────────────────────────────
exports.resolveAlert = async (req, res) => {
  try {
    const { id }     = req.params;
    const { status } = req.body;

    const alert = await Alert.findByIdAndUpdate(
      id,
      { status, resolvedAt: new Date(), resolvedBy: req.user._id },
      { new: true }
    );
    if (!alert) return res.status(404).json({ success: false, message: 'Alert not found.' });

    res.json({ success: true, alert });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Failed to update alert.' });
  }
};

// ── LIST USERS ──────────────────────────────────────────────
exports.getUsers = async (req, res) => {
  try {
    const { page = 1, limit = 20 } = req.query;
    const skip  = (parseInt(page) - 1) * parseInt(limit);
    const total = await User.countDocuments();

    const users = await User.find()
      .select('-password')
      .sort({ createdAt: -1 })
      .skip(skip)
      .limit(parseInt(limit))
      .lean();

    // Attach last login info for each user
    const enriched = await Promise.all(users.map(async (u) => {
      const last = await LoginEvent.findOne({ userId: u._id, status: 'success' })
        .sort({ loginTime: -1 }).lean();
      const totalUserLogins    = await LoginEvent.countDocuments({ userId: u._id });
      const suspiciousUserLogins = await LoginEvent.countDocuments({ userId: u._id, isSuspicious: true });
      return { ...u, lastLogin: last, totalLogins: totalUserLogins, suspiciousLogins: suspiciousUserLogins };
    }));

    res.json({ success: true, users: enriched, pagination: { total, page: parseInt(page), limit: parseInt(limit), totalPages: Math.ceil(total / parseInt(limit)) } });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Failed to fetch users.' });
  }
};
