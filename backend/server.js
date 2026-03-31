/**
 * ============================================================
 * FRAUD DETECTION SYSTEM - Main Server Entry Point
 * server.js
 * ============================================================
 * Initializes Express app, connects to MongoDB, registers
 * all middleware and route handlers, then starts the server.
 */

require('dotenv').config();
const express = require('express');
const cors = require('cors');
const cookieParser = require('cookie-parser');
const path = require('path');
const connectDB = require('./config/database');

// ── Route Imports ──────────────────────────────────────────
const authRoutes    = require('./routes/authRoutes');
const loginRoutes   = require('./routes/loginRoutes');
const adminRoutes   = require('./routes/adminRoutes');
const alertRoutes   = require('./routes/alertRoutes');

// ── App Initialization ─────────────────────────────────────
const app  = express();
const PORT = process.env.PORT || 5000;

// ── Connect to MongoDB ─────────────────────────────────────
connectDB();

// ── Global Middleware ──────────────────────────────────────
app.use(cors({
  origin: [process.env.FRONTEND_URL || 'http://localhost:3000', 'http://localhost:5000'],
  credentials: true,
}));
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());

// Serve static frontend files
app.use(express.static(path.join(__dirname, '../frontend/public')));

// ── API Routes ─────────────────────────────────────────────
app.use('/api/auth',   authRoutes);
app.use('/api/login',  loginRoutes);
app.use('/api/admin',  adminRoutes);
app.use('/api/alerts', alertRoutes);

// ── Frontend Page Routes ───────────────────────────────────
app.get('/',            (req, res) => res.sendFile(path.join(__dirname, '../frontend/views/login.html')));
app.get('/register',    (req, res) => res.sendFile(path.join(__dirname, '../frontend/views/register.html')));
app.get('/dashboard',   (req, res) => res.sendFile(path.join(__dirname, '../frontend/views/dashboard.html')));
app.get('/admin',       (req, res) => res.sendFile(path.join(__dirname, '../frontend/views/admin.html')));
app.get('/otp',         (req, res) => res.sendFile(path.join(__dirname, '../frontend/views/otp.html')));

// ── Health Check ───────────────────────────────────────────
app.get('/api/health', (req, res) => {
  res.json({ status: 'OK', timestamp: new Date(), service: 'FraudGuard API' });
});

// ── 404 Handler ────────────────────────────────────────────
app.use((req, res) => {
  res.status(404).json({ success: false, message: 'Route not found' });
});

// ── Global Error Handler ───────────────────────────────────
app.use((err, req, res, next) => {
  console.error('❌ Unhandled error:', err.stack);
  res.status(500).json({
    success: false,
    message: process.env.NODE_ENV === 'production' ? 'Internal server error' : err.message,
  });
});

// ── Start Server ───────────────────────────────────────────
app.listen(PORT, () => {
  console.log(`
  ╔═══════════════════════════════════════════╗
  ║   🛡️  FraudGuard Detection System         ║
  ║   Server running on port ${PORT}            ║
  ║   Environment: ${process.env.NODE_ENV}         ║
  ╚═══════════════════════════════════════════╝
  `);
});

module.exports = app;
