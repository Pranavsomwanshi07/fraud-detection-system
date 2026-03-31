/**
 * ============================================================
 * controllers/authController.js
 * ============================================================
 * Handles user registration, login, logout, and OTP verification.
 * Login flow integrates fraud detection + alert generation.
 */

const User          = require('../models/User');
const LoginEvent    = require('../models/LoginEvent');
const Alert         = require('../models/Alert');
const { analyzeLoginEvent, getRiskLevel } = require('../services/fraudDetectionService');
const { sendSecurityAlert, sendOTPEmail } = require('../services/emailService');
const { getClientIP, getLocationFromIP, parseDevice } = require('../utils/geoHelper');
const { generateToken } = require('../middleware/authMiddleware');
const crypto        = require('crypto');

// ── REGISTER ────────────────────────────────────────────────
exports.register = async (req, res) => {
  try {
    const { username, email, password } = req.body;

    // Check for duplicates
    const existingUser = await User.findOne({ $or: [{ email }, { username }] });
    if (existingUser) {
      const field = existingUser.email === email ? 'Email' : 'Username';
      return res.status(400).json({ success: false, message: `${field} already registered.` });
    }

    // Create user
    const user = await User.create({ username, email, password });

    const token = generateToken(user._id, user.role);

    res.status(201).json({
      success: true,
      message: 'Account created successfully!',
      token,
      user: { id: user._id, username: user.username, email: user.email, role: user.role },
    });
  } catch (error) {
    console.error('Register error:', error);
    res.status(500).json({ success: false, message: 'Registration failed. Please try again.' });
  }
};

// ── LOGIN ───────────────────────────────────────────────────
exports.login = async (req, res) => {
  try {
    const { username, password } = req.body;

    // Collect request metadata
    const ip     = getClientIP(req);
    const device = parseDevice(req.headers['user-agent']);
    const location = getLocationFromIP(ip);
    const now    = new Date();
    const hour   = now.getHours();

    // Find user (include password for comparison)
    const user = await User.findOne({
      $or: [{ username }, { email: username }],
    }).select('+password +otpSecret +otpExpires');

    // ── Track attempt count for this IP/user ───────────────
    const oneDayAgo = new Date(Date.now() - 24 * 60 * 60 * 1000);
    const recentAttemptCount = user
      ? await LoginEvent.countDocuments({ userId: user._id, status: 'failed', loginTime: { $gte: oneDayAgo } })
      : 0;

    // ── User Not Found ─────────────────────────────────────
    if (!user) {
      return res.status(401).json({ success: false, message: 'Invalid username or password.' });
    }

    // ── Account Locked? ────────────────────────────────────
    if (user.isLocked) {
      const minutesLeft = Math.ceil((user.lockUntil - Date.now()) / 60000);
      await _recordLoginEvent(user, ip, device, location, hour, 'blocked', 'account_locked', recentAttemptCount, 80, ['Account locked due to too many failed attempts'], {});
      return res.status(423).json({
        success: false,
        message: `Account locked due to too many failed attempts. Try again in ${minutesLeft} minutes.`,
        code: 'ACCOUNT_LOCKED',
      });
    }

    // ── Wrong Password ─────────────────────────────────────
    const passwordMatch = await user.comparePassword(password);
    if (!passwordMatch) {
      await user.incrementFailedAttempts();
      const attemptsLeft = Math.max(0, 10 - user.failedLoginAttempts);

      // Record failed event
      await _recordLoginEvent(user, ip, device, location, hour, 'failed', 'wrong_password', recentAttemptCount + 1, Math.min(recentAttemptCount * 6, 30), [], {});

      return res.status(401).json({
        success: false,
        message: `Invalid password. ${attemptsLeft > 0 ? `${attemptsLeft} attempts remaining before lockout.` : 'Account will be locked.'}`,
        attemptsLeft,
      });
    }

    // ── Password OK — Run Fraud Analysis ──────────────────
    const analysisInput = {
      device, location,
      loginHour:    hour,
      loginTime:    now,
      attemptCount: recentAttemptCount + 1,
      ipAddress:    ip,
    };

    const analysis = await analyzeLoginEvent(analysisInput, user._id);

    // ── Record Login Event ─────────────────────────────────
    const loginEvent = await _recordLoginEvent(
      user, ip, device, location, hour,
      analysis.fraudScore >= 70 ? 'otp_required' : 'success',
      '',
      recentAttemptCount + 1,
      analysis.fraudScore,
      analysis.suspiciousReasons,
      analysis.flags,
    );

    // ── High Risk: Require OTP ─────────────────────────────
    if (analysis.fraudScore >= 70 || analysis.isSuspicious) {
      // Generate 6-digit OTP
      const otp        = Math.floor(100000 + Math.random() * 900000).toString();
      const otpExpires = new Date(Date.now() + 5 * 60 * 1000); // 5 minutes

      user.otpSecret   = otp;
      user.otpExpires  = otpExpires;
      user.otpRequired = true;
      await user.save();

      // Send alert email + OTP
      await sendSecurityAlert(user, loginEvent, {
        fraudScore: analysis.fraudScore,
        riskLevel:  analysis.riskLevel,
        reasons:    analysis.suspiciousReasons,
      });
      await sendOTPEmail(user, otp);

      // Create alert record
      await _createAlert(user._id, loginEvent._id, analysis, 'high_risk_score');

      return res.status(200).json({
        success: true,
        requireOTP: true,
        message:    'Suspicious activity detected. OTP sent to your email for verification.',
        userId:     user._id,
        fraudScore: analysis.fraudScore,
        riskLevel:  analysis.riskLevel,
        reasons:    analysis.suspiciousReasons,
      });
    }

    // ── Medium Risk: Alert but allow login ────────────────
    if (analysis.isSuspicious) {
      sendSecurityAlert(user, loginEvent, {
        fraudScore: analysis.fraudScore,
        riskLevel:  analysis.riskLevel,
        reasons:    analysis.suspiciousReasons,
      }).catch(() => {});
      await _createAlert(user._id, loginEvent._id, analysis, 'new_location');
    }

    // ── Successful Login ───────────────────────────────────
    await user.resetFailedAttempts();
    const token = generateToken(user._id, user.role);

    // Set token as HTTP-only cookie
    res.cookie('token', token, {
      httpOnly: true,
      secure:   process.env.NODE_ENV === 'production',
      sameSite: 'strict',
      maxAge:   7 * 24 * 60 * 60 * 1000, // 7 days
    });

    res.json({
      success:    true,
      message:    'Login successful!',
      token,
      fraudScore: analysis.fraudScore,
      riskLevel:  analysis.riskLevel,
      user: {
        id:       user._id,
        username: user.username,
        email:    user.email,
        role:     user.role,
      },
    });

  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({ success: false, message: 'Login failed. Please try again.' });
  }
};

// ── VERIFY OTP ──────────────────────────────────────────────
exports.verifyOTP = async (req, res) => {
  try {
    const { userId, otp } = req.body;

    const user = await User.findById(userId).select('+otpSecret +otpExpires');
    if (!user) return res.status(404).json({ success: false, message: 'User not found.' });

    // Check OTP validity
    if (!user.otpSecret || !user.otpExpires) {
      return res.status(400).json({ success: false, message: 'No OTP requested. Please login again.' });
    }
    if (new Date() > user.otpExpires) {
      return res.status(400).json({ success: false, message: 'OTP has expired. Please login again.' });
    }
    if (user.otpSecret !== otp.trim()) {
      return res.status(400).json({ success: false, message: 'Invalid OTP. Please check your email.' });
    }

    // Clear OTP fields
    user.otpSecret   = undefined;
    user.otpExpires  = undefined;
    user.otpRequired = false;
    await user.resetFailedAttempts(); // also saves

    // Mark login event as OTP verified
    await LoginEvent.findOneAndUpdate(
      { userId: user._id, status: 'otp_required' },
      { $set: { otpVerified: true, status: 'success' } },
      { sort: { loginTime: -1 } }
    );

    const token = generateToken(user._id, user.role);
    res.cookie('token', token, {
      httpOnly: true,
      secure:   process.env.NODE_ENV === 'production',
      sameSite: 'strict',
      maxAge:   7 * 24 * 60 * 60 * 1000,
    });

    res.json({
      success: true,
      message: 'OTP verified successfully!',
      token,
      user: { id: user._id, username: user.username, email: user.email, role: user.role },
    });
  } catch (error) {
    console.error('OTP verify error:', error);
    res.status(500).json({ success: false, message: 'OTP verification failed.' });
  }
};

// ── LOGOUT ──────────────────────────────────────────────────
exports.logout = async (req, res) => {
  res.clearCookie('token');
  res.json({ success: true, message: 'Logged out successfully.' });
};

// ── GET CURRENT USER ────────────────────────────────────────
exports.getMe = async (req, res) => {
  res.json({ success: true, user: req.user });
};

// ── PRIVATE HELPERS ─────────────────────────────────────────

async function _recordLoginEvent(user, ip, device, location, hour, status, failureReason, attemptCount, fraudScore, reasons, flags) {
  return LoginEvent.create({
    userId:           user._id,
    username:         user.username,
    ipAddress:        ip,
    location,
    device,
    loginTime:        new Date(),
    loginHour:        hour,
    loginDay:         new Date().getDay(),
    loginMonth:       new Date().getMonth() + 1,
    status,
    failureReason,
    attemptCount,
    fraudScore,
    isSuspicious:     fraudScore >= 40 || reasons.length >= 2,
    suspiciousReasons: reasons,
    isNewDevice:      flags.isNewDevice  || false,
    isNewLocation:    flags.isNewLocation|| false,
    isUnusualTime:    flags.isUnusualTime|| false,
  });
}

async function _createAlert(userId, loginEventId, analysis, alertType) {
  const severityMap = { safe: 'low', low: 'low', medium: 'medium', high: 'high', critical: 'critical' };
  return Alert.create({
    userId,
    loginEventId,
    alertType,
    severity:    severityMap[analysis.riskLevel] || 'medium',
    title:       `Suspicious Login Detected — Risk Score: ${analysis.fraudScore}/100`,
    description: analysis.suspiciousReasons.join('; ') || 'Unusual login pattern detected.',
    fraudScore:  analysis.fraudScore,
    emailSent:   true,
    otpRequired: analysis.fraudScore >= 70,
  });
}
