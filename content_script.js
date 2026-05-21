'use strict';

// ── Notify background of current page ────────────────────────────────────────
browser.runtime.sendMessage({
  type: 'PAGE_HOST',
  host: window.location.hostname,
  url:  window.location.href
});

// ── Inject fingerprinting interceptor into page context ───────────────────────
// Content scripts run in an isolated world and cannot intercept native API calls.
// We inject a <script> tag that runs in the page context instead.
(function injectFingerprintDetector() {
  const script = document.createElement('script');
  script.src = browser.runtime.getURL('injected.js');
  script.onload = () => script.remove();
  const target = document.head || document.documentElement;
  if (target) {
    target.appendChild(script);
  } else {
    // Fallback: wait for document element
    document.addEventListener('DOMContentLoaded', () => {
      (document.head || document.documentElement).appendChild(script);
    }, { once: true });
  }
})();

// ── Relay messages from injected.js → background ─────────────────────────────
window.addEventListener('message', (event) => {
  if (event.source !== window) return;
  if (!event.data || event.data.source !== 'privacy-guardian-injected') return;

  const { type, category, method, details } = event.data;
  if (type === 'FINGERPRINT_DETECTED') {
    browser.runtime.sendMessage({ type: 'FINGERPRINT_DETECTED', category, method, details });
  }
});

// ── Storage collection (localStorage, sessionStorage, IndexedDB) ──────────────
function collectStorageData() {
  const pageHost = window.location.hostname;
  const storageData = {
    localStorage:   [],
    sessionStorage: [],
    indexedDB:      []
  };

  // localStorage
  try {
    for (let i = 0; i < localStorage.length; i++) {
      const key   = localStorage.key(i);
      const value = localStorage.getItem(key) || '';
      storageData.localStorage.push({
        key,
        size:   new Blob([key, value]).size,
        domain: pageHost
      });
    }
  } catch (_) {}

  // sessionStorage
  try {
    for (let i = 0; i < sessionStorage.length; i++) {
      const key   = sessionStorage.key(i);
      const value = sessionStorage.getItem(key) || '';
      storageData.sessionStorage.push({
        key,
        size:   new Blob([key, value]).size,
        domain: pageHost
      });
    }
  } catch (_) {}

  // IndexedDB – enumerate databases (supported in Firefox)
  if (indexedDB && typeof indexedDB.databases === 'function') {
    indexedDB.databases().then(dbs => {
      dbs.forEach(db => {
        storageData.indexedDB.push({
          name:   db.name,
          version: db.version,
          domain: pageHost
        });
      });
      browser.runtime.sendMessage({ type: 'STORAGE_DATA', data: storageData });
    }).catch(() => {
      browser.runtime.sendMessage({ type: 'STORAGE_DATA', data: storageData });
    });
  } else {
    browser.runtime.sendMessage({ type: 'STORAGE_DATA', data: storageData });
  }
}

// ── Suspicious script detection ───────────────────────────────────────────────
const SUSPICIOUS_DOMAINS = new Set([
  'doubleclick.net', 'googlesyndication.com', 'googletagmanager.com',
  'connect.facebook.net', 'scorecardresearch.com', 'quantserve.com',
  'adnxs.com', 'adsrvr.org', 'rubiconproject.com', 'criteo.com',
  'taboola.com', 'outbrain.com', 'hotjar.com', 'fullstory.com',
  'mouseflow.com', 'mixpanel.com', 'amplitude.com'
]);

const SUSPICIOUS_URL_PATTERNS = [
  /track(ing|er)?[./]/i,
  /analytics?\./i,
  /pixel[./]/i,
  /beacon[./]/i,
  /fingerprint/i,
  /collect(or)?\./i
];

function getBaseDomain(hostname) {
  if (!hostname) return '';
  const parts = hostname.split('.');
  return parts.length <= 2 ? hostname : parts.slice(-2).join('.');
}

function isSuspiciousScript(src) {
  try {
    const u    = new URL(src);
    const host = u.hostname;

    for (const domain of SUSPICIOUS_DOMAINS) {
      if (host === domain || host.endsWith('.' + domain)) return 'known-tracker';
    }
    for (const re of SUSPICIOUS_URL_PATTERNS) {
      if (re.test(src)) return 'suspicious-pattern';
    }
  } catch (_) {}
  return null;
}

function detectSuspiciousScripts() {
  const pageHost   = window.location.hostname;
  const pageBase   = getBaseDomain(pageHost);
  const scripts    = document.querySelectorAll('script[src]');

  scripts.forEach(script => {
    try {
      const src      = script.src;
      const srcHost  = new URL(src).hostname;
      const srcBase  = getBaseDomain(srcHost);
      const isExternal = srcBase !== pageBase;

      if (!isExternal) return;

      const reason = isSuspiciousScript(src);
      if (reason) {
        browser.runtime.sendMessage({
          type: 'SUSPICIOUS_SCRIPT',
          data: { src, host: srcHost, reason, timestamp: Date.now() }
        });
      }
    } catch (_) {}
  });
}

// ── Run after DOM is interactive ──────────────────────────────────────────────
if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', () => {
    collectStorageData();
    detectSuspiciousScripts();
  }, { once: true });
} else {
  collectStorageData();
  detectSuspiciousScripts();
}
