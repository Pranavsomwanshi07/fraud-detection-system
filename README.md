# 🛡️ FraudGuard — Suspicious Login / Fraud Behavior Detection System

A production-grade web application that detects suspicious login activity using **behavioral analysis**, **geo-location tracking**, **device fingerprinting**, and **AI-driven risk scoring**.

---

## 📁 Complete Project Structure

```
fraud-detection/
│
├── backend/                          # Node.js + Express API
│   ├── config/
│   │   └── database.js               # MongoDB connection with retry logic
│   ├── controllers/
│   │   ├── authController.js         # Register, Login, Logout, OTP verification
│   │   └── adminController.js        # Admin stats, events, alerts, users
│   ├── middleware/
│   │   ├── authMiddleware.js         # JWT authentication + RBAC authorization
│   │   └── rateLimiter.js            # Brute-force rate limiting
│   ├── models/
│   │   ├── User.js                   # User schema (bcrypt, OTP, lock state)
│   │   ├── LoginEvent.js             # Login attempt record (full metadata)
│   │   └── Alert.js                  # Security alert records
│   ├── routes/
│   │   ├── authRoutes.js             # POST /register, /login, /verify-otp, /logout
│   │   ├── loginRoutes.js            # GET /history, /suspicious
│   │   ├── adminRoutes.js            # Admin-only protected endpoints
│   │   └── alertRoutes.js            # User alert endpoint
│   ├── services/
│   │   ├── fraudDetectionService.js  # ⭐ CORE: Risk scoring engine
│   │   └── emailService.js           # Security alert + OTP emails
│   ├── utils/
│   │   └── geoHelper.js              # IP geolocation + device fingerprinting
│   ├── .env                          # Environment configuration
│   ├── package.json
│   └── server.js                     # Express app entry point
│
├── frontend/
│   ├── public/
│   │   ├── css/
│   │   │   └── style.css             # Global cyberpunk dark theme
│   │   └── js/
│   │       └── app.js                # Shared utilities (API, Auth, Toast, Risk)
│   └── views/
│       ├── login.html                # Login page with live threat ticker
│       ├── register.html             # Registration with password strength meter
│       ├── otp.html                  # OTP verification (6-digit input boxes)
│       ├── dashboard.html            # User security dashboard
│       └── admin.html                # Admin command center with charts
│
└── scripts/
    ├── seedData.js                   # Sample data generator (180+ login events)
    └── package.json
```

---

## 🚀 Step-by-Step Setup

### Prerequisites
- Node.js v18+
- MongoDB v6+ (local or Atlas)
- Git

---

### Step 1 — Clone & Install

```bash
# Install backend dependencies
cd fraud-detection/backend
npm install

# Install seed script dependencies
cd ../scripts
npm install
```

---

### Step 2 — Configure Environment

Edit `backend/.env`:

```env
PORT=5000
NODE_ENV=development
MONGODB_URI=mongodb://localhost:27017/fraud_detection
JWT_SECRET=your_super_secret_key_change_this_in_production
JWT_EXPIRES_IN=7d

# Gmail SMTP (for email alerts & OTP)
EMAIL_HOST=smtp.gmail.com
EMAIL_PORT=587
EMAIL_USER=your_gmail@gmail.com
EMAIL_PASS=your_gmail_app_password     # Use App Password, not account password
EMAIL_FROM=FraudGuard <your_gmail@gmail.com>

# Fraud thresholds
MAX_FAILED_ATTEMPTS=5
UNUSUAL_HOUR_START=0
UNUSUAL_HOUR_END=5
```

> **Gmail App Password:** Go to Google Account → Security → 2-Step Verification → App Passwords → Generate one for "Mail"

---

### Step 3 — Start MongoDB

```bash
# Option A: Local MongoDB
mongod --dbpath /data/db

# Option B: MongoDB Atlas — just update MONGODB_URI in .env
```

---

### Step 4 — Seed Sample Data

```bash
cd fraud-detection/scripts
node seedData.js
```

Output:
```
✅ Connected to MongoDB
👥 Creating users...
   ✓ 👑 admin (admin@fraudguard.com)
   ✓ 👤 alice_smith (alice@example.com)
   ...
📊 Generating login events...
   ✓ alice_smith: 45 events, 11 suspicious
   ...
✅ SEED COMPLETE! — 6 users, 198 events, 47 suspicious, 47 alerts
```

---

### Step 5 — Run the Server

```bash
cd fraud-detection/backend
npm run dev     # Development (with nodemon auto-reload)
# OR
npm start       # Production
```

---

### Step 6 — Open the App

| URL | Page |
|-----|------|
| http://localhost:5000 | Login |
| http://localhost:5000/register | Register |
| http://localhost:5000/dashboard | User Dashboard |
| http://localhost:5000/admin | Admin Panel |
| http://localhost:5000/otp | OTP Verification |
| http://localhost:5000/api/health | API Health Check |

---

## 🔑 Default Credentials (after seeding)

| Role | Email | Password |
|------|-------|----------|
| **Admin** | admin@fraudguard.com | Admin@123456 |
| User | alice@example.com | Alice@1234 |
| User | bob@example.com | Bob@12345 |
| Suspicious | eve@suspicious.com | Eve@12345 |

---

## 🧠 Fraud Detection Rules

| Rule | Trigger | Points Added |
|------|---------|-------------|
| Failed Attempts | > 5 fails in 24h | +5 per attempt (max 30) |
| New Device | Unknown browser/OS fingerprint | +25 |
| New Country | Login from unvisited country | +25 |
| New City | Same country, new city | +15 |
| Off-Hours | Login between 12am–5am | +15 |
| Personal Pattern | > 6h from usual login time | +8 |
| Login Burst | > 10 logins in 1 hour | +5 |
| Tor/Suspicious IP | Known bad IP ranges | +20 |

**Risk Levels:**
- 🟢 Safe (0–19) — Normal behavior
- 🟡 Low (20–39) — Slightly unusual
- 🟠 Medium (40–59) — Alert user
- 🔴 High (60–79) — OTP required
- ⛔ Critical (80–100) — OTP required + email alert

---

## 🌐 API Endpoints

### Auth
```
POST /api/auth/register          Register new user
POST /api/auth/login             Login (returns token or OTP challenge)
POST /api/auth/verify-otp        Verify OTP code
POST /api/auth/logout            Logout (clears cookie)
GET  /api/auth/me                Get current user
```

### User
```
GET  /api/login/history          Get own login history
GET  /api/login/suspicious       Get suspicious events
GET  /api/alerts                 Get own alerts
```

### Admin (requires admin role)
```
GET  /api/admin/stats            Dashboard statistics + chart data
GET  /api/admin/login-events     Paginated login events (filters: suspicious, status, search)
GET  /api/admin/alerts           Paginated alerts
PATCH /api/admin/alerts/:id      Resolve / mark false positive
GET  /api/admin/users            All users with stats
```

---

## 🔐 Security Features

- **JWT** stored as HttpOnly cookie + Authorization header
- **bcrypt** password hashing (salt rounds: 12)
- **Rate limiting**: 10 login attempts / 15min per IP
- **Account lockout**: 30min lock after 10 failed attempts
- **OTP expiry**: 5 minutes
- **CORS** restricted to configured origin
- **Validation** on all inputs via express-validator
- **Role-based access control** on all admin routes

---

## 🛠️ Troubleshooting

**MongoDB won't connect:**
```bash
# Check MongoDB is running
sudo systemctl status mongod
# Start it
sudo systemctl start mongod
```

**Email not sending:**
- Make sure you're using a Gmail **App Password** (not your account password)
- Enable 2-Factor Authentication first, then generate App Password
- App is still functional without email — OTP is logged to console in dev mode

**Port 5000 in use:**
```bash
# Change PORT in .env to 3001 or any free port
PORT=3001
```

**"Cannot GET /" after starting:**
```bash
# Make sure you're running from the backend folder
cd fraud-detection/backend
npm run dev
```
