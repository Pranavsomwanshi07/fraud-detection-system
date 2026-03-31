/**
 * ============================================================
 * models/User.js
 * ============================================================
 * MongoDB schema for registered users.
 * Stores credentials, role, OTP state, and account lock status.
 */

const mongoose = require('mongoose');
const bcrypt   = require('bcryptjs');

const UserSchema = new mongoose.Schema({
  // ── Basic Info ─────────────────────────────────────────
  username: {
    type: String,
    required: [true, 'Username is required'],
    unique: true,
    trim: true,
    minlength: [3, 'Username must be at least 3 characters'],
    maxlength: [30, 'Username cannot exceed 30 characters'],
  },
  email: {
    type: String,
    required: [true, 'Email is required'],
    unique: true,
    lowercase: true,
    trim: true,
    match: [/^\S+@\S+\.\S+$/, 'Please enter a valid email'],
  },
  password: {
    type: String,
    required: [true, 'Password is required'],
    minlength: [8, 'Password must be at least 8 characters'],
    select: false, // Never return password in queries by default
  },

  // ── Role ───────────────────────────────────────────────
  role: {
    type: String,
    enum: ['user', 'admin'],
    default: 'user',
  },

  // ── Account State ──────────────────────────────────────
  isActive: { type: Boolean, default: true },
  isEmailVerified: { type: Boolean, default: false },

  // ── Failed Login Tracking ──────────────────────────────
  failedLoginAttempts: { type: Number, default: 0 },
  lockUntil: { type: Date, default: null }, // Account lock expiry

  // ── OTP Fields ─────────────────────────────────────────
  otpSecret: { type: String, select: false },   // Current OTP value
  otpExpires: { type: Date, default: null },     // OTP expiry timestamp
  otpRequired: { type: Boolean, default: false }, // Flag: OTP needed on next login

  // ── Timestamps ─────────────────────────────────────────
  lastLoginAt: { type: Date, default: null },
  createdAt:   { type: Date, default: Date.now },
  updatedAt:   { type: Date, default: Date.now },
}, { timestamps: true });

// ── Pre-save Hook: Hash Password ───────────────────────────
UserSchema.pre('save', async function (next) {
  // Only hash if password field was modified
  if (!this.isModified('password')) return next();
  const salt = await bcrypt.genSalt(12);
  this.password = await bcrypt.hash(this.password, salt);
  next();
});

// ── Instance Method: Compare Passwords ────────────────────
UserSchema.methods.comparePassword = async function (candidatePassword) {
  return bcrypt.compare(candidatePassword, this.password);
};

// ── Virtual: Is Account Currently Locked? ─────────────────
UserSchema.virtual('isLocked').get(function () {
  return this.lockUntil && this.lockUntil > Date.now();
});

// ── Instance Method: Increment Failed Attempts ────────────
UserSchema.methods.incrementFailedAttempts = async function () {
  this.failedLoginAttempts += 1;
  // Lock account for 30 minutes after 10 failed attempts
  if (this.failedLoginAttempts >= 10) {
    this.lockUntil = new Date(Date.now() + 30 * 60 * 1000);
  }
  await this.save();
};

// ── Instance Method: Reset Failed Attempts ────────────────
UserSchema.methods.resetFailedAttempts = async function () {
  this.failedLoginAttempts = 0;
  this.lockUntil           = null;
  this.lastLoginAt         = new Date();
  await this.save();
};

module.exports = mongoose.model('User', UserSchema);
