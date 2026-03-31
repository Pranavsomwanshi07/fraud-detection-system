/**
 * ============================================================
 * models/LoginEvent.js
 * ============================================================
 * Records every login attempt (success or failure) with full
 * behavioral metadata used for fraud detection analysis.
 */

const mongoose = require('mongoose');

const LoginEventSchema = new mongoose.Schema({
  // ── User Reference ─────────────────────────────────────
  userId: {
    type: mongoose.Schema.Types.ObjectId,
    ref: 'User',
    required: true,
    index: true,
  },
  username: { type: String, required: true },

  // ── Network Info ───────────────────────────────────────
  ipAddress: { type: String, required: true },

  // ── Location (resolved from IP via geoip-lite) ─────────
  location: {
    country:   { type: String, default: 'Unknown' },
    countryCode: { type: String, default: 'XX' },
    region:    { type: String, default: 'Unknown' },
    city:      { type: String, default: 'Unknown' },
    latitude:  { type: Number, default: 0 },
    longitude: { type: Number, default: 0 },
    timezone:  { type: String, default: 'UTC' },
  },

  // ── Device / Browser Info (parsed via ua-parser-js) ────
  device: {
    browser:      { type: String, default: 'Unknown' },
    browserVersion: { type: String, default: '' },
    os:           { type: String, default: 'Unknown' },
    osVersion:    { type: String, default: '' },
    deviceType:   { type: String, default: 'desktop' }, // desktop|mobile|tablet
    deviceVendor: { type: String, default: 'Unknown' },
    userAgent:    { type: String, default: '' },
    fingerprint:  { type: String, default: '' }, // Hash of browser+os combo
  },

  // ── Timing ─────────────────────────────────────────────
  loginTime:   { type: Date, default: Date.now, index: true },
  loginHour:   { type: Number, default: 0 },   // 0–23, for pattern analysis
  loginDay:    { type: Number, default: 0 },   // 0=Sun … 6=Sat
  loginMonth:  { type: Number, default: 0 },   // 1–12

  // ── Attempt Result ─────────────────────────────────────
  status: {
    type: String,
    enum: ['success', 'failed', 'blocked', 'otp_required'],
    default: 'success',
    index: true,
  },
  failureReason: { type: String, default: '' }, // e.g. 'wrong_password'

  // ── Cumulative Attempt Count (at time of this event) ───
  attemptCount: { type: Number, default: 1 },

  // ── Fraud Detection Results ────────────────────────────
  fraudScore: { type: Number, default: 0, min: 0, max: 100 },
  isSuspicious: { type: Boolean, default: false, index: true },
  suspiciousReasons: [{ type: String }], // List of triggered rules

  // ── Flags ──────────────────────────────────────────────
  isNewDevice:   { type: Boolean, default: false },
  isNewLocation: { type: Boolean, default: false },
  isUnusualTime: { type: Boolean, default: false },

  // ── Alert Status ───────────────────────────────────────
  alertSent:    { type: Boolean, default: false },
  otpVerified:  { type: Boolean, default: false },
  reviewed:     { type: Boolean, default: false }, // Admin reviewed
}, {
  timestamps: true,
});

// ── Compound Index for fast user history queries ───────────
LoginEventSchema.index({ userId: 1, loginTime: -1 });
LoginEventSchema.index({ isSuspicious: 1, loginTime: -1 });

module.exports = mongoose.model('LoginEvent', LoginEventSchema);
