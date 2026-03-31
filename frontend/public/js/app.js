/**
 * ============================================================
 * public/js/app.js  — Global Utilities
 * ============================================================
 * Shared helpers: toast notifications, API wrapper, auth utils,
 * risk score rendering, and general UI helpers.
 */

// ── API Base URL ───────────────────────────────────────────
const API_BASE = '/api';

// ── Toast Notification System ──────────────────────────────
const Toast = {
  container: null,

  init() {
    if (!this.container) {
      this.container = document.createElement('div');
      this.container.id = 'toast-container';
      document.body.appendChild(this.container);
    }
  },

  show(message, type = 'info', title = '', duration = 4000) {
    this.init();
    const icons = { success: '✓', error: '✕', warning: '⚠', info: 'ℹ' };
    const titles = { success: 'Success', error: 'Error', warning: 'Warning', info: 'Info' };

    const toast = document.createElement('div');
    toast.className = `toast ${type}`;
    toast.innerHTML = `
      <span class="toast-icon">${icons[type]}</span>
      <div class="toast-body">
        <strong>${title || titles[type]}</strong>
        ${message}
      </div>
      <span class="toast-close" onclick="Toast.remove(this.parentElement)">×</span>
    `;
    this.container.appendChild(toast);
    if (duration > 0) setTimeout(() => this.remove(toast), duration);
    return toast;
  },

  remove(toast) {
    if (!toast || !toast.parentElement) return;
    toast.classList.add('removing');
    setTimeout(() => toast.remove(), 300);
  },

  success(msg, title) { return this.show(msg, 'success', title); },
  error(msg, title)   { return this.show(msg, 'error',   title, 6000); },
  warning(msg, title) { return this.show(msg, 'warning', title); },
  info(msg, title)    { return this.show(msg, 'info',    title); },
};

// ── API Wrapper ────────────────────────────────────────────
const Api = {
  async request(method, endpoint, data = null, options = {}) {
    const token = Auth.getToken();
    const headers = { 'Content-Type': 'application/json' };
    if (token) headers['Authorization'] = `Bearer ${token}`;

    const config = {
      method,
      headers,
      credentials: 'include',
      ...options,
    };
    if (data && method !== 'GET') config.body = JSON.stringify(data);

    try {
      const res = await fetch(`${API_BASE}${endpoint}`, config);
      const json = await res.json();

      if (res.status === 401) {
        Auth.clearToken();
        if (!window.location.pathname.includes('login') &&
            !window.location.pathname === '/') {
          window.location.href = '/';
        }
      }
      return { ok: res.ok, status: res.status, data: json };
    } catch (err) {
      console.error('API error:', err);
      return { ok: false, status: 0, data: { message: 'Network error. Please try again.' } };
    }
  },

  get:    (endpoint)       => Api.request('GET',    endpoint),
  post:   (endpoint, data) => Api.request('POST',   endpoint, data),
  patch:  (endpoint, data) => Api.request('PATCH',  endpoint, data),
  delete: (endpoint)       => Api.request('DELETE', endpoint),
};

// ── Auth Helpers ───────────────────────────────────────────
const Auth = {
  getToken()  { return localStorage.getItem('fg_token'); },
  setToken(t) { localStorage.setItem('fg_token', t); },
  clearToken(){ localStorage.removeItem('fg_token'); localStorage.removeItem('fg_user'); },

  getUser()   {
    try { return JSON.parse(localStorage.getItem('fg_user') || 'null'); }
    catch(e) { return null; }
  },
  setUser(u)  { localStorage.setItem('fg_user', JSON.stringify(u)); },

  isLoggedIn(){ return !!this.getToken(); },
  isAdmin()   { return this.getUser()?.role === 'admin'; },

  async logout() {
    await Api.post('/auth/logout');
    this.clearToken();
    window.location.href = '/';
  },

  // Guard: redirect to login if not authenticated
  requireAuth() {
    if (!this.isLoggedIn()) { window.location.href = '/'; return false; }
    return true;
  },
  // Guard: redirect to dashboard if already logged in
  requireGuest() {
    if (this.isLoggedIn()) { window.location.href = '/dashboard'; return false; }
    return true;
  },
};

// ── Risk Score Helpers ─────────────────────────────────────
const Risk = {
  getLevel(score) {
    if (score >= 80) return 'critical';
    if (score >= 60) return 'high';
    if (score >= 40) return 'medium';
    if (score >= 20) return 'low';
    return 'safe';
  },
  getColor(score) {
    const colors = { critical: '#ff2d55', high: '#ff6b35', medium: '#ff9500', low: '#ffd700', safe: '#00ff88' };
    return colors[this.getLevel(score)];
  },
  getLabel(score) {
    const labels = { critical: 'CRITICAL', high: 'HIGH', medium: 'MEDIUM', low: 'LOW', safe: 'SAFE' };
    return labels[this.getLevel(score)];
  },
  badge(score) {
    const level = this.getLevel(score);
    return `<span class="risk-badge ${level}">
      <span>●</span> ${this.getLabel(score)} ${score}
    </span>`;
  },
  bar(score) {
    const color = this.getColor(score);
    return `
      <div class="score-bar-wrap">
        <div style="display:flex;justify-content:space-between;margin-bottom:4px;">
          <span style="font-size:10px;color:var(--text-label)">RISK SCORE</span>
          <span style="font-size:11px;font-family:var(--font-display);color:${color}">${score}/100</span>
        </div>
        <div class="score-bar-track">
          <div class="score-bar-fill" style="width:${score}%;background:${color}"></div>
        </div>
      </div>`;
  },
};

// ── Time / Date Helpers ────────────────────────────────────
const TimeUtil = {
  format(dateStr) {
    if (!dateStr) return 'Never';
    const d = new Date(dateStr);
    return d.toLocaleString('en-US', { month:'short', day:'numeric', hour:'2-digit', minute:'2-digit' });
  },
  timeAgo(dateStr) {
    if (!dateStr) return 'Never';
    const diff = Date.now() - new Date(dateStr).getTime();
    const mins = Math.floor(diff / 60000);
    if (mins < 1) return 'Just now';
    if (mins < 60) return `${mins}m ago`;
    const hrs = Math.floor(mins / 60);
    if (hrs < 24) return `${hrs}h ago`;
    return `${Math.floor(hrs / 24)}d ago`;
  },
};

// ── DOM Helpers ────────────────────────────────────────────
const $ = (selector, ctx = document) => ctx.querySelector(selector);
const $$ = (selector, ctx = document) => [...ctx.querySelectorAll(selector)];

function setLoading(btn, loading) {
  if (!btn) return;
  btn.disabled = loading;
  btn.classList.toggle('loading', loading);
  const spinner = btn.querySelector('.spinner');
  const text    = btn.querySelector('.btn-text');
  if (spinner) spinner.style.display = loading ? 'block' : 'none';
}

function showError(fieldName, message) {
  const input = document.querySelector(`[name="${fieldName}"]`);
  const errEl = document.querySelector(`[data-error="${fieldName}"]`);
  if (input) input.classList.add('error');
  if (errEl) { errEl.textContent = message; errEl.classList.add('show'); }
}
function clearErrors() {
  $$('.form-control.error').forEach(el => el.classList.remove('error'));
  $$('.form-error.show').forEach(el => { el.classList.remove('show'); el.textContent = ''; });
}

// ── Device Location / Flag ─────────────────────────────────
function flagEmoji(countryCode) {
  if (!countryCode || countryCode.length !== 2) return '🌐';
  try {
    return String.fromCodePoint(
      ...countryCode.toUpperCase().split('').map(c => 0x1F1E6 + c.charCodeAt(0) - 65)
    );
  } catch { return '🌐'; }
}

function deviceIcon(deviceType) {
  const icons = { mobile: '📱', tablet: '📟', desktop: '🖥️' };
  return icons[deviceType] || '🖥️';
}

// ── Animate counter ────────────────────────────────────────
function animateCounter(el, target, duration = 1200) {
  if (!el) return;
  const start    = parseInt(el.textContent) || 0;
  const range    = target - start;
  const startTime = performance.now();
  const step = (now) => {
    const elapsed  = now - startTime;
    const progress = Math.min(elapsed / duration, 1);
    const eased    = 1 - Math.pow(1 - progress, 3); // ease-out cubic
    el.textContent = Math.round(start + range * eased);
    if (progress < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}

// ── Password strength ──────────────────────────────────────
function passwordStrength(password) {
  let score = 0;
  if (password.length >= 8)  score++;
  if (password.length >= 12) score++;
  if (/[A-Z]/.test(password)) score++;
  if (/[0-9]/.test(password)) score++;
  if (/[^A-Za-z0-9]/.test(password)) score++;
  const levels = ['', 'Very Weak', 'Weak', 'Fair', 'Strong', 'Very Strong'];
  const colors = ['', '#ff2d55', '#ff6b35', '#ff9500', '#ffd700', '#00ff88'];
  return { score, label: levels[score] || 'Very Weak', color: colors[score] || '#ff2d55' };
}
