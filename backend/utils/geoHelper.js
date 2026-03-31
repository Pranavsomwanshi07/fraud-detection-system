/**
 * ============================================================
 * utils/geoHelper.js
 * ============================================================
 * Utilities for extracting IP geolocation and device/browser
 * fingerprinting from incoming HTTP requests.
 */

const geoip    = require('geoip-lite');
const UAParser = require('ua-parser-js');
const crypto   = require('crypto');

/**
 * Extract client IP from request object.
 * Handles proxies and load balancers via X-Forwarded-For header.
 */
function getClientIP(req) {
  const forwarded = req.headers['x-forwarded-for'];
  if (forwarded) {
    // X-Forwarded-For can be a comma-separated list; take the first
    return forwarded.split(',')[0].trim();
  }
  return req.connection?.remoteAddress
      || req.socket?.remoteAddress
      || req.ip
      || '0.0.0.0';
}

/**
 * Resolve geographic location from an IP address.
 * Falls back gracefully if IP is local/private or unresolvable.
 */
function getLocationFromIP(ip) {
  // Skip geolookup for localhost / private IPs
  const privateRanges = ['127.0.0.1', '::1', 'localhost'];
  if (privateRanges.includes(ip) || ip.startsWith('192.168.') || ip.startsWith('10.')) {
    return {
      country:     'Local',
      countryCode: 'LO',
      region:      'Local',
      city:        'Localhost',
      latitude:    0,
      longitude:   0,
      timezone:    'UTC',
    };
  }

  const geo = geoip.lookup(ip);
  if (!geo) {
    return {
      country:     'Unknown',
      countryCode: 'XX',
      region:      'Unknown',
      city:        'Unknown',
      latitude:    0,
      longitude:   0,
      timezone:    'UTC',
    };
  }

  return {
    country:     geo.country   || 'Unknown',
    countryCode: geo.country   || 'XX',
    region:      geo.region    || 'Unknown',
    city:        geo.city      || 'Unknown',
    latitude:    geo.ll?.[0]   || 0,
    longitude:   geo.ll?.[1]   || 0,
    timezone:    geo.timezone  || 'UTC',
  };
}

/**
 * Parse User-Agent string into structured device info.
 * Also generates a device fingerprint hash.
 */
function parseDevice(userAgentString) {
  const parser  = new UAParser(userAgentString || '');
  const result  = parser.getResult();

  const browser      = result.browser.name  || 'Unknown';
  const browserVer   = result.browser.major || '';
  const os           = result.os.name       || 'Unknown';
  const osVersion    = result.os.version    || '';
  const deviceType   = result.device.type   || 'desktop';
  const deviceVendor = result.device.vendor || 'Unknown';

  // Create a stable fingerprint from browser+os combination
  // (Not perfect but good enough for demo; production should use browser fingerprinting JS)
  const fingerprintRaw = `${browser}|${browserVer}|${os}|${osVersion}|${deviceType}`;
  const fingerprint    = crypto.createHash('sha256').update(fingerprintRaw).digest('hex').substring(0, 16);

  return {
    browser,
    browserVersion: browserVer,
    os,
    osVersion,
    deviceType,
    deviceVendor,
    userAgent:  userAgentString || '',
    fingerprint,
  };
}

/**
 * Generate a unique session ID for tracking login sessions
 */
function generateSessionId() {
  return crypto.randomBytes(32).toString('hex');
}

module.exports = { getClientIP, getLocationFromIP, parseDevice, generateSessionId };
