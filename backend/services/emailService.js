/**
 * ============================================================
 * services/emailService.js
 * ============================================================
 * Handles all outbound email notifications using Nodemailer.
 * Sends security alerts, OTP codes, and welcome emails.
 */

const nodemailer = require('nodemailer');

// ── Create Transporter ─────────────────────────────────────
const transporter = nodemailer.createTransport({
  host:   process.env.EMAIL_HOST   || 'smtp.gmail.com',
  port:   parseInt(process.env.EMAIL_PORT) || 587,
  secure: false, // true for 465, false for other ports
  auth: {
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS,
  },
  tls: { rejectUnauthorized: false },
});

// ── Verify Connection on Startup ───────────────────────────
transporter.verify((error) => {
  if (error) {
    console.warn('⚠️  Email service not configured:', error.message);
  } else {
    console.log('✅ Email service ready');
  }
});

/**
 * Send a security alert email when suspicious login is detected
 */
async function sendSecurityAlert(user, loginEvent, alertDetails) {
  const riskColor = alertDetails.riskLevel === 'critical' ? '#ff2d2d'
    : alertDetails.riskLevel === 'high'     ? '#ff6b35'
    : alertDetails.riskLevel === 'medium'   ? '#ffa500' : '#ffd700';

  const html = `
  <!DOCTYPE html>
  <html>
  <head>
    <style>
      body { font-family: 'Segoe UI', sans-serif; background: #0d0d0d; color: #e0e0e0; margin:0; padding:0; }
      .container { max-width: 600px; margin: 30px auto; background: #1a1a2e; border-radius: 12px; overflow: hidden; border: 1px solid #2a2a4a; }
      .header { background: linear-gradient(135deg, #0f3460, #16213e); padding: 30px; text-align: center; }
      .header h1 { color: #e94560; margin: 0; font-size: 24px; }
      .header p { color: #a0a0b0; margin: 5px 0 0; }
      .body { padding: 30px; }
      .alert-badge { background: ${riskColor}22; border: 1px solid ${riskColor}; border-radius: 8px; padding: 15px; margin: 20px 0; }
      .alert-badge h3 { color: ${riskColor}; margin: 0 0 5px; }
      .info-row { display: flex; justify-content: space-between; padding: 8px 0; border-bottom: 1px solid #2a2a4a; }
      .info-label { color: #888; font-size: 13px; }
      .info-value { color: #e0e0e0; font-size: 13px; font-weight: 600; }
      .score-bar { background: #2a2a4a; border-radius: 20px; height: 8px; margin: 10px 0; overflow: hidden; }
      .score-fill { height: 100%; background: ${riskColor}; border-radius: 20px; width: ${alertDetails.fraudScore}%; }
      .reasons { background: #0d0d1a; border-radius: 8px; padding: 15px; margin: 15px 0; }
      .reason-item { color: #ff9500; font-size: 13px; padding: 4px 0; }
      .reason-item::before { content: '⚠️ '; }
      .cta { text-align: center; margin: 25px 0; }
      .btn { background: #e94560; color: white; padding: 12px 30px; border-radius: 8px; text-decoration: none; font-weight: 700; display: inline-block; }
      .footer { background: #0d0d1a; padding: 20px; text-align: center; color: #555; font-size: 12px; }
    </style>
  </head>
  <body>
    <div class="container">
      <div class="header">
        <h1>🛡️ FraudGuard Security Alert</h1>
        <p>Suspicious login activity detected on your account</p>
      </div>
      <div class="body">
        <p>Hello <strong>${user.username}</strong>,</p>
        <p>We detected suspicious activity on your FraudGuard account. Please review the details below:</p>

        <div class="alert-badge">
          <h3>⚠️ ${alertDetails.riskLevel.toUpperCase()} RISK — Score: ${alertDetails.fraudScore}/100</h3>
          <div class="score-bar"><div class="score-fill"></div></div>
        </div>

        <div>
          <div class="info-row"><span class="info-label">Login Time</span><span class="info-value">${new Date(loginEvent.loginTime).toUTCString()}</span></div>
          <div class="info-row"><span class="info-label">IP Address</span><span class="info-value">${loginEvent.ipAddress}</span></div>
          <div class="info-row"><span class="info-label">Location</span><span class="info-value">${loginEvent.location.city}, ${loginEvent.location.country}</span></div>
          <div class="info-row"><span class="info-label">Device</span><span class="info-value">${loginEvent.device.browser} on ${loginEvent.device.os}</span></div>
        </div>

        ${alertDetails.reasons.length > 0 ? `
        <div class="reasons">
          <p style="color:#e0e0e0; margin:0 0 10px; font-weight:600;">Why was this flagged?</p>
          ${alertDetails.reasons.map(r => `<div class="reason-item">${r}</div>`).join('')}
        </div>` : ''}

        <p>If this was you, you can ignore this email. If you don't recognize this activity, please secure your account immediately.</p>

        <div class="cta">
          <a href="${process.env.FRONTEND_URL || 'http://localhost:5000'}" class="btn">Review My Account</a>
        </div>
      </div>
      <div class="footer">
        <p>FraudGuard Security System • This is an automated message</p>
        <p>© ${new Date().getFullYear()} FraudGuard. All rights reserved.</p>
      </div>
    </div>
  </body>
  </html>`;

  try {
    await transporter.sendMail({
      from:    process.env.EMAIL_FROM || 'FraudGuard Security <noreply@fraudguard.com>',
      to:      user.email,
      subject: `🚨 Security Alert: Suspicious login detected (Risk Score: ${alertDetails.fraudScore}/100)`,
      html,
    });
    console.log(`📧 Security alert sent to ${user.email}`);
    return true;
  } catch (err) {
    console.error('❌ Failed to send security alert email:', err.message);
    return false;
  }
}

/**
 * Send OTP verification email
 */
async function sendOTPEmail(user, otp) {
  const html = `
  <!DOCTYPE html>
  <html>
  <head>
    <style>
      body { font-family: 'Segoe UI', sans-serif; background: #0d0d0d; color: #e0e0e0; margin:0; padding:0; }
      .container { max-width: 500px; margin: 30px auto; background: #1a1a2e; border-radius: 12px; overflow: hidden; border: 1px solid #2a2a4a; }
      .header { background: linear-gradient(135deg, #0f3460, #16213e); padding: 30px; text-align: center; }
      .header h1 { color: #00d4ff; margin: 0; font-size: 22px; }
      .body { padding: 30px; text-align: center; }
      .otp-box { background: #0d0d1a; border: 2px dashed #00d4ff; border-radius: 12px; padding: 25px; margin: 25px 0; }
      .otp-code { font-size: 42px; font-weight: 900; letter-spacing: 12px; color: #00d4ff; font-family: monospace; }
      .expires { color: #ff9500; font-size: 14px; margin-top: 10px; }
      .footer { background: #0d0d1a; padding: 15px; text-align: center; color: #555; font-size: 12px; }
    </style>
  </head>
  <body>
    <div class="container">
      <div class="header">
        <h1>🔐 Verification Required</h1>
      </div>
      <div class="body">
        <p>Hello <strong>${user.username}</strong>,</p>
        <p>Use the OTP code below to verify your login. This code expires in <strong>5 minutes</strong>.</p>
        <div class="otp-box">
          <div class="otp-code">${otp}</div>
          <div class="expires">⏱ Expires in 5 minutes</div>
        </div>
        <p style="color:#888; font-size:13px;">Never share this code with anyone. FraudGuard will never ask for your OTP.</p>
      </div>
      <div class="footer">FraudGuard Security System</div>
    </div>
  </body>
  </html>`;

  try {
    await transporter.sendMail({
      from:    process.env.EMAIL_FROM || 'FraudGuard Security <noreply@fraudguard.com>',
      to:      user.email,
      subject: `🔐 Your FraudGuard OTP Code: ${otp}`,
      html,
    });
    console.log(`📧 OTP sent to ${user.email}`);
    return true;
  } catch (err) {
    console.error('❌ Failed to send OTP email:', err.message);
    return false;
  }
}

module.exports = { sendSecurityAlert, sendOTPEmail };
