/**
 * ============================================================
 * scripts/seedData.js
 * ============================================================
 * Populates the database with realistic sample data including:
 *   - Admin and regular users
 *   - Login events spanning 30 days
 *   - Mix of safe, suspicious, and failed logins
 *   - Alerts and risk scores
 *
 * Usage: node scripts/seedData.js
 * ============================================================
 */

require('dotenv').config({ path: '../backend/.env' });
const mongoose = require('mongoose');
const bcrypt   = require('bcryptjs');

// ── Connect ────────────────────────────────────────────────
const MONGODB_URI = process.env.MONGODB_URI || 'mongodb://localhost:27017/fraud_detection';

async function connect() {
  await mongoose.connect(MONGODB_URI);
  console.log('✅ Connected to MongoDB');
}

// ── Inline Schema Definitions ──────────────────────────────
// (Duplicated here so seed script is standalone)
const UserSchema = new mongoose.Schema({
  username: String, email: String, password: String,
  role: { type: String, default: 'user' },
  isActive: { type: Boolean, default: true },
  failedLoginAttempts: { type: Number, default: 0 },
  lockUntil: Date, lastLoginAt: Date,
  otpSecret: String, otpExpires: Date, otpRequired: Boolean,
}, { timestamps: true });

UserSchema.pre('save', async function(next) {
  if (!this.isModified('password')) return next();
  this.password = await bcrypt.hash(this.password, 12);
  next();
});

const LoginEventSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  username: String,
  ipAddress: String,
  location: { country: String, countryCode: String, region: String, city: String, latitude: Number, longitude: Number, timezone: String },
  device: { browser: String, browserVersion: String, os: String, osVersion: String, deviceType: String, deviceVendor: String, userAgent: String, fingerprint: String },
  loginTime: Date, loginHour: Number, loginDay: Number, loginMonth: Number,
  status: { type: String, enum: ['success','failed','blocked','otp_required'], default: 'success' },
  failureReason: String, attemptCount: Number,
  fraudScore: Number, isSuspicious: Boolean, suspiciousReasons: [String],
  isNewDevice: Boolean, isNewLocation: Boolean, isUnusualTime: Boolean,
  alertSent: Boolean, otpVerified: Boolean, reviewed: Boolean,
}, { timestamps: true });

const AlertSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  loginEventId: { type: mongoose.Schema.Types.ObjectId, ref: 'LoginEvent' },
  alertType: String, severity: String, title: String, description: String,
  fraudScore: Number,
  status: { type: String, default: 'open' },
  emailSent: Boolean, otpRequired: Boolean, resolvedAt: Date, resolvedBy: mongoose.Schema.Types.ObjectId,
}, { timestamps: true });

const User       = mongoose.models.User       || mongoose.model('User', UserSchema);
const LoginEvent = mongoose.models.LoginEvent || mongoose.model('LoginEvent', LoginEventSchema);
const Alert      = mongoose.models.Alert      || mongoose.model('Alert', AlertSchema);

// ── Sample Data ────────────────────────────────────────────

const USERS = [
  { username: 'admin',       email: 'admin@fraudguard.com',   password: 'Admin@123456',   role: 'admin' },
  { username: 'alice_smith', email: 'alice@example.com',      password: 'Alice@1234',     role: 'user'  },
  { username: 'bob_jones',   email: 'bob@example.com',        password: 'Bob@12345',      role: 'user'  },
  { username: 'carol_white', email: 'carol@example.com',      password: 'Carol@1234',     role: 'user'  },
  { username: 'david_black', email: 'david@example.com',      password: 'David@1234',     role: 'user'  },
  { username: 'eve_hacker',  email: 'eve@suspicious.com',     password: 'Eve@12345',      role: 'user'  },
];

const LOCATIONS = [
  { country: 'India',          countryCode: 'IN', region: 'Maharashtra', city: 'Mumbai',        latitude: 19.07,  longitude: 72.87,  timezone: 'Asia/Kolkata'      },
  { country: 'India',          countryCode: 'IN', region: 'Karnataka',   city: 'Bangalore',     latitude: 12.97,  longitude: 77.59,  timezone: 'Asia/Kolkata'      },
  { country: 'United States',  countryCode: 'US', region: 'California',  city: 'San Francisco', latitude: 37.77,  longitude: -122.4, timezone: 'America/Los_Angeles'},
  { country: 'United States',  countryCode: 'US', region: 'New York',    city: 'New York',      latitude: 40.71,  longitude: -74.0,  timezone: 'America/New_York'  },
  { country: 'Russia',         countryCode: 'RU', region: 'Moscow',      city: 'Moscow',        latitude: 55.75,  longitude: 37.61,  timezone: 'Europe/Moscow'     },
  { country: 'China',          countryCode: 'CN', region: 'Beijing',     city: 'Beijing',       latitude: 39.91,  longitude: 116.39, timezone: 'Asia/Shanghai'     },
  { country: 'Germany',        countryCode: 'DE', region: 'Bavaria',     city: 'Munich',        latitude: 48.13,  longitude: 11.57,  timezone: 'Europe/Berlin'     },
  { country: 'United Kingdom', countryCode: 'GB', region: 'England',     city: 'London',        latitude: 51.50,  longitude: -0.12,  timezone: 'Europe/London'     },
  { country: 'Brazil',         countryCode: 'BR', region: 'Sao Paulo',   city: 'Sao Paulo',     latitude: -23.5,  longitude: -46.6,  timezone: 'America/Sao_Paulo' },
  { country: 'Nigeria',        countryCode: 'NG', region: 'Lagos',       city: 'Lagos',         latitude: 6.45,   longitude: 3.39,   timezone: 'Africa/Lagos'      },
];

const DEVICES = [
  { browser: 'Chrome',  browserVersion: '119', os: 'Windows', osVersion: '11',    deviceType: 'desktop', fingerprint: 'a1b2c3d4e5f60001' },
  { browser: 'Firefox', browserVersion: '119', os: 'macOS',   osVersion: '14',    deviceType: 'desktop', fingerprint: 'b2c3d4e5f6a10002' },
  { browser: 'Safari',  browserVersion: '17',  os: 'iOS',     osVersion: '17',    deviceType: 'mobile',  fingerprint: 'c3d4e5f6a1b20003' },
  { browser: 'Chrome',  browserVersion: '118', os: 'Android', osVersion: '13',    deviceType: 'mobile',  fingerprint: 'd4e5f6a1b2c30004' },
  { browser: 'Edge',    browserVersion: '119', os: 'Windows', osVersion: '10',    deviceType: 'desktop', fingerprint: 'e5f6a1b2c3d40005' },
  { browser: 'Tor',     browserVersion: '13',  os: 'Linux',   osVersion: 'Kali',  deviceType: 'desktop', fingerprint: 'f6a1b2c3d4e50006' }, // Suspicious
];

const IPS = [
  '203.88.150.12',  // Mumbai, India
  '115.99.224.75',  // Bangalore, India
  '104.16.123.45',  // US (Cloudflare)
  '185.220.101.33', // Tor exit node (suspicious)
  '91.108.4.100',   // Russia (Telegram-like)
  '39.156.69.79',   // China
  '192.168.1.100',  // Local
  '72.229.28.185',  // New York
  '89.31.57.3',     // Europe
  '154.123.45.67',  // Nigeria
];

// ── Helper: random element ─────────────────────────────────
const rnd  = arr => arr[Math.floor(Math.random() * arr.length)];
const rndI = (min, max) => Math.floor(Math.random() * (max - min + 1)) + min;

function rndDate(daysAgo) {
  const d = new Date();
  d.setDate(d.getDate() - daysAgo);
  d.setHours(rndI(0, 23), rndI(0, 59), rndI(0, 59));
  return d;
}

// ── Generate Login Events for a User ──────────────────────
function generateEvents(userId, username, count, homeLocation, homeDevice, homeIP) {
  const events = [];

  for (let i = 0; i < count; i++) {
    const daysAgo   = rndI(0, 30);
    const loginTime = rndDate(daysAgo);
    const hour      = loginTime.getHours();

    // Decide if this is a suspicious event (20% chance after first 5)
    const isTrySuspicious = i > 4 && Math.random() < 0.25;

    const location  = isTrySuspicious ? rnd(LOCATIONS.filter(l => l.country !== homeLocation.country)) : homeLocation;
    const device    = isTrySuspicious && Math.random() < 0.4 ? rnd(DEVICES.filter(d => d.fingerprint !== homeDevice.fingerprint)) : homeDevice;
    const ip        = isTrySuspicious ? rnd(IPS.filter(ip => ip !== homeIP)) : homeIP;
    const isFailed  = Math.random() < (isTrySuspicious ? 0.4 : 0.08);
    const attempts  = isFailed ? rndI(1, 8) : 1;

    // Calculate fraud score
    let fraudScore = 5;
    const reasons  = [];
    const flags    = { isNewDevice: false, isNewLocation: false, isUnusualTime: false };

    if (location.country !== homeLocation.country) {
      fraudScore += 25;
      flags.isNewLocation = true;
      reasons.push(`Login from new country: ${location.country}`);
    } else if (location.city !== homeLocation.city) {
      fraudScore += 12;
      flags.isNewLocation = true;
      reasons.push(`Login from new city: ${location.city}`);
    }

    if (device.fingerprint !== homeDevice.fingerprint) {
      fraudScore += 22;
      flags.isNewDevice = true;
      reasons.push('Login from unrecognized device');
    }

    if (hour >= 0 && hour < 5) {
      fraudScore += 15;
      flags.isUnusualTime = true;
      reasons.push(`Login at unusual hour: ${hour}:00 AM`);
    }

    if (attempts > 5) {
      fraudScore += Math.min(30, attempts * 4);
      reasons.push(`${attempts} failed login attempts`);
    }

    if (ip === '185.220.101.33') {
      fraudScore += 20;
      reasons.push('Login from known Tor exit node');
    }

    fraudScore = Math.min(Math.round(fraudScore * (0.8 + Math.random() * 0.4)), 100);
    const isSuspicious = fraudScore >= 40 || reasons.length >= 2;

    events.push({
      userId,
      username,
      ipAddress:   ip,
      location,
      device: { ...device, userAgent: `Mozilla/5.0 (${device.os}) AppleWebKit/537.36` },
      loginTime,
      loginHour:   hour,
      loginDay:    loginTime.getDay(),
      loginMonth:  loginTime.getMonth() + 1,
      status:      isFailed ? 'failed' : (fraudScore >= 70 ? 'otp_required' : 'success'),
      failureReason: isFailed ? 'wrong_password' : '',
      attemptCount:  attempts,
      fraudScore,
      isSuspicious,
      suspiciousReasons: reasons,
      ...flags,
      alertSent:    isSuspicious,
      otpVerified:  fraudScore >= 70 && !isFailed,
      reviewed:     Math.random() < 0.3,
    });
  }

  return events;
}

// ── Main Seed Function ─────────────────────────────────────
async function seed() {
  await connect();

  console.log('🗑️  Clearing existing data...');
  await User.deleteMany({});
  await LoginEvent.deleteMany({});
  await Alert.deleteMany({});

  console.log('👥 Creating users...');
  const createdUsers = [];
  for (const u of USERS) {
    const user = new User(u);
    await user.save();
    createdUsers.push(user);
    console.log(`   ✓ ${u.role === 'admin' ? '👑' : '👤'} ${u.username} (${u.email}) — pwd: ${u.password}`);
  }

  console.log('\n📊 Generating login events...');

  // User-specific home locations/devices (for realistic baseline)
  const userProfiles = [
    { loc: LOCATIONS[0], dev: DEVICES[0], ip: IPS[0], count: 45 },  // alice: Mumbai
    { loc: LOCATIONS[1], dev: DEVICES[1], ip: IPS[1], count: 38 },  // bob: Bangalore
    { loc: LOCATIONS[2], dev: DEVICES[2], ip: IPS[2], count: 30 },  // carol: SF
    { loc: LOCATIONS[3], dev: DEVICES[4], ip: IPS[7], count: 25 },  // david: NY
    { loc: LOCATIONS[5], dev: DEVICES[5], ip: IPS[5], count: 60 },  // eve: attacker behavior
  ];

  const allEvents = [];
  let alertsToCreate = [];

  for (let i = 0; i < createdUsers.length - 1; i++) {
    // Skip admin (index 0)
    const user = createdUsers[i + 1]; // alice, bob, carol, david, eve
    const prof = userProfiles[i];
    if (!prof) continue;

    const events = generateEvents(user._id, user.username, prof.count, prof.loc, prof.dev, prof.ip);
    allEvents.push(...events);

    const suspEvents = events.filter(e => e.isSuspicious);
    console.log(`   ✓ ${user.username}: ${events.length} events, ${suspEvents.length} suspicious`);
  }

  console.log(`\n💾 Inserting ${allEvents.length} login events...`);
  const savedEvents = await LoginEvent.insertMany(allEvents);

  // Create alerts for suspicious events
  console.log('🚨 Generating alerts...');
  const suspiciousEvents = savedEvents.filter(e => e.isSuspicious);

  for (const event of suspiciousEvents) {
    const level = event.fraudScore >= 80 ? 'critical' : event.fraudScore >= 60 ? 'high' : event.fraudScore >= 40 ? 'medium' : 'low';
    const types = ['brute_force', 'new_device', 'new_location', 'unusual_time', 'high_risk_score'];
    const alertType = event.isNewLocation ? 'new_location' : event.isNewDevice ? 'new_device' : event.isUnusualTime ? 'unusual_time' : event.fraudScore >= 80 ? 'high_risk_score' : 'brute_force';

    alertsToCreate.push({
      userId:      event.userId,
      loginEventId: event._id,
      alertType,
      severity:    level,
      title:       `Suspicious Login — Risk Score: ${event.fraudScore}/100`,
      description: event.suspiciousReasons.slice(0, 2).join('; ') || 'Unusual login pattern detected.',
      fraudScore:  event.fraudScore,
      status:      Math.random() < 0.3 ? 'resolved' : 'open',
      emailSent:   true,
      otpRequired: event.fraudScore >= 70,
    });
  }

  await Alert.insertMany(alertsToCreate);
  console.log(`   ✓ Created ${alertsToCreate.length} alerts`);

  console.log('\n' + '='.repeat(55));
  console.log('✅ SEED COMPLETE! Summary:');
  console.log(`   Users:       ${createdUsers.length}`);
  console.log(`   Login Events: ${allEvents.length}`);
  console.log(`   Suspicious:  ${suspiciousEvents.length}`);
  console.log(`   Alerts:      ${alertsToCreate.length}`);
  console.log('\n🔑 Login Credentials:');
  console.log('   Admin: admin@fraudguard.com / Admin@123456');
  console.log('   User:  alice@example.com    / Alice@1234');
  console.log('='.repeat(55));

  await mongoose.disconnect();
  process.exit(0);
}

seed().catch(err => {
  console.error('❌ Seed error:', err);
  process.exit(1);
});
