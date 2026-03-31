/**
 * ============================================================
 * services/fraudDetectionService.js
 * ============================================================
 * CORE FRAUD DETECTION ENGINE
 *
 * Analyzes each login event against historical behavior patterns
 * and known fraud indicators. Returns a risk score (0–100) and
 * a list of triggered rules.
 *
 * Risk Score Breakdown:
 *  - Failed attempts (0–30 pts)
 *  - New device      (0–25 pts)
 *  - New location    (0–25 pts)
 *  - Unusual time    (0–15 pts)
 *  - Frequency burst (0–5  pts)
 * ============================================================
 */

const LoginEvent = require('../models/LoginEvent');

// ── Thresholds (configurable via .env) ─────────────────────
const MAX_FAILED    = parseInt(process.env.MAX_FAILED_ATTEMPTS) || 5;
const UNUSUAL_START = parseInt(process.env.UNUSUAL_HOUR_START)  || 0;  // 12am
const UNUSUAL_END   = parseInt(process.env.UNUSUAL_HOUR_END)    || 5;  // 5am

/**
 * Main entry point.
 * @param {Object} currentEvent - The new login event being analyzed
 * @param {string} userId       - User's MongoDB ObjectId
 * @returns {Object} { fraudScore, isSuspicious, suspiciousReasons, flags }
 */
async function analyzeLoginEvent(currentEvent, userId) {
  // Fetch last 50 successful logins for this user (history baseline)
  const history = await LoginEvent.find({
    userId,
    status: 'success',
  })
    .sort({ loginTime: -1 })
    .limit(50)
    .lean();

  // Fetch recent failed attempts (last 24 hours)
  const oneDayAgo = new Date(Date.now() - 24 * 60 * 60 * 1000);
  const recentFails = await LoginEvent.countDocuments({
    userId,
    status: 'failed',
    loginTime: { $gte: oneDayAgo },
  });

  let fraudScore        = 0;
  let suspiciousReasons = [];
  let flags             = { isNewDevice: false, isNewLocation: false, isUnusualTime: false };

  // ── RULE 1: Too Many Failed Attempts ──────────────────────
  const failScore = checkFailedAttempts(recentFails, currentEvent.attemptCount);
  if (failScore.score > 0) {
    fraudScore += failScore.score;
    suspiciousReasons.push(...failScore.reasons);
  }

  // ── RULE 2: New Device Detection ──────────────────────────
  const deviceScore = checkNewDevice(currentEvent.device.fingerprint, history);
  if (deviceScore.score > 0) {
    fraudScore       += deviceScore.score;
    flags.isNewDevice = true;
    suspiciousReasons.push(...deviceScore.reasons);
  }

  // ── RULE 3: New Location Detection ────────────────────────
  const locationScore = checkNewLocation(currentEvent.location, history);
  if (locationScore.score > 0) {
    fraudScore          += locationScore.score;
    flags.isNewLocation  = true;
    suspiciousReasons.push(...locationScore.reasons);
  }

  // ── RULE 4: Unusual Login Time ────────────────────────────
  const timeScore = checkUnusualTime(currentEvent.loginHour, history);
  if (timeScore.score > 0) {
    fraudScore          += timeScore.score;
    flags.isUnusualTime  = true;
    suspiciousReasons.push(...timeScore.reasons);
  }

  // ── RULE 5: High Frequency Burst ──────────────────────────
  const burstScore = await checkLoginBurst(userId);
  if (burstScore.score > 0) {
    fraudScore += burstScore.score;
    suspiciousReasons.push(...burstScore.reasons);
  }

  // Cap score at 100
  fraudScore = Math.min(Math.round(fraudScore), 100);

  const isSuspicious = fraudScore >= 40 || suspiciousReasons.length >= 2;

  return {
    fraudScore,
    isSuspicious,
    suspiciousReasons,
    flags,
    riskLevel: getRiskLevel(fraudScore),
  };
}

// ── Rule Implementations ───────────────────────────────────

/**
 * Rule 1: Evaluate failed login attempts
 * Score: up to 30 points
 */
function checkFailedAttempts(recentFails, currentAttemptCount) {
  const score   = [];
  const reasons = [];

  // Recent 24-hour failures
  if (recentFails >= MAX_FAILED) {
    const pts = Math.min(30, recentFails * 5);
    score.push(pts);
    reasons.push(`${recentFails} failed login attempts in last 24 hours (threshold: ${MAX_FAILED})`);
  } else if (recentFails >= 3) {
    score.push(10);
    reasons.push(`${recentFails} failed login attempts detected`);
  }

  // Current session attempt count
  if (currentAttemptCount > 3) {
    score.push(5);
    reasons.push(`Multiple attempts in current session (${currentAttemptCount} attempts)`);
  }

  return { score: score.reduce((a, b) => a + b, 0), reasons };
}

/**
 * Rule 2: Detect login from new/unrecognized device
 * Score: 25 points for completely new device
 */
function checkNewDevice(fingerprint, history) {
  if (!fingerprint || history.length === 0) {
    // First ever login or no fingerprint – low risk only
    return { score: history.length === 0 ? 0 : 10, reasons: history.length > 0 ? ['Login from unrecognized device fingerprint'] : [] };
  }

  const knownFingerprints = new Set(history.map(e => e.device?.fingerprint).filter(Boolean));

  if (!knownFingerprints.has(fingerprint)) {
    return {
      score: 25,
      reasons: ['Login from a new/unrecognized device or browser'],
    };
  }

  return { score: 0, reasons: [] };
}

/**
 * Rule 3: Detect login from new geographic location
 * Score: 25 pts for new country, 15 pts for same country but new city
 */
function checkNewLocation(location, history) {
  if (history.length === 0) return { score: 0, reasons: [] };
  if (!location || location.country === 'Unknown') return { score: 5, reasons: ['Unable to determine login location'] };

  const knownCountries = new Set(history.map(e => e.location?.country).filter(Boolean));
  const knownCities    = new Set(history.map(e => e.location?.city).filter(Boolean));

  if (!knownCountries.has(location.country)) {
    return {
      score: 25,
      reasons: [`Login from new country: ${location.country} (${location.city})`],
    };
  }

  if (!knownCities.has(location.city) && location.city !== 'Unknown') {
    return {
      score: 15,
      reasons: [`Login from new city: ${location.city}, ${location.country}`],
    };
  }

  return { score: 0, reasons: [] };
}

/**
 * Rule 4: Detect login at unusual hours compared to typical patterns
 * Score: 15 pts for middle-of-night login, 8 pts if abnormal vs personal history
 */
function checkUnusualTime(loginHour, history) {
  const reasons = [];
  let score     = 0;

  // Global unusual hours (midnight to 5am)
  if (loginHour >= UNUSUAL_START && loginHour < UNUSUAL_END) {
    score  += 15;
    reasons.push(`Login at unusual hour: ${formatHour(loginHour)} (off-hours window)`);
  }

  // Compare against user's personal login history pattern
  if (history.length >= 5) {
    const usualHours = history.map(e => e.loginHour).filter(h => h !== undefined);
    const avgHour    = usualHours.reduce((a, b) => a + b, 0) / usualHours.length;
    const deviation  = Math.abs(loginHour - avgHour);

    // More than 6 hours from usual average
    if (deviation > 6 && score === 0) {
      score  += 8;
      reasons.push(`Login ${deviation.toFixed(0)} hours away from your usual login time (avg: ${formatHour(Math.round(avgHour))})`);
    }
  }

  return { score, reasons };
}

/**
 * Rule 5: Detect abnormally high login frequency (burst)
 * Score: 5 pts for > 10 logins in 1 hour
 */
async function checkLoginBurst(userId) {
  const oneHourAgo = new Date(Date.now() - 60 * 60 * 1000);
  const recentCount = await LoginEvent.countDocuments({
    userId,
    loginTime: { $gte: oneHourAgo },
  });

  if (recentCount > 10) {
    return {
      score: 5,
      reasons: [`Unusual login frequency: ${recentCount} logins in the past hour`],
    };
  }
  return { score: 0, reasons: [] };
}

// ── Helpers ───────────────────────────────────────────────

/** Convert numeric hour to readable string */
function formatHour(hour) {
  if (hour === 0) return '12:00 AM';
  if (hour < 12) return `${hour}:00 AM`;
  if (hour === 12) return '12:00 PM';
  return `${hour - 12}:00 PM`;
}

/** Map score to human-readable risk level */
function getRiskLevel(score) {
  if (score >= 80) return 'critical';
  if (score >= 60) return 'high';
  if (score >= 40) return 'medium';
  if (score >= 20) return 'low';
  return 'safe';
}

/**
 * Get risk color (for frontend display)
 */
function getRiskColor(score) {
  if (score >= 80) return '#ff2d2d';
  if (score >= 60) return '#ff6b35';
  if (score >= 40) return '#ffa500';
  if (score >= 20) return '#ffd700';
  return '#00c851';
}

module.exports = {
  analyzeLoginEvent,
  getRiskLevel,
  getRiskColor,
};
