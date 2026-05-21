'use strict';

// ── Per-tab data store ────────────────────────────────────────────────────────
const tabData = {};

function initTabData(tabId) {
  tabData[tabId] = {
    pageHost: null,
    pageUrl: null,
    thirdPartyRequests: [],   // { url, host, type, statusCode, suspicious, cookieSync }
    cookies: {
      all: [],                // all cookies for this page
      firstParty: [],
      thirdParty: [],
      session: [],
      persistent: [],
      supercookies: []
    },
    storage: {
      localStorage: [],
      sessionStorage: [],
      indexedDB: []
    },
    fingerprinting: {
      canvas: [],
      webgl: [],
      audio: []
    },
    hijacking: {
      suspiciousScripts: [],
      redirections: []
    },
    timestamp: Date.now()
  };
}

// ── Tab lifecycle ─────────────────────────────────────────────────────────────
browser.tabs.onCreated.addListener((tab) => {
  initTabData(tab.id);
});

browser.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status === 'loading' && changeInfo.url) {
    initTabData(tabId);
    try {
      const url = new URL(changeInfo.url);
      tabData[tabId].pageHost = url.hostname;
      tabData[tabId].pageUrl  = changeInfo.url;
    } catch (_) {}
  }

  // When page finishes loading, snapshot all cookies for that URL
  if (changeInfo.status === 'complete' && tab.url) {
    if (!tabData[tabId]) initTabData(tabId);
    try {
      const url = new URL(tab.url);
      tabData[tabId].pageHost = url.hostname;
      tabData[tabId].pageUrl  = tab.url;
      const cookies = await browser.cookies.getAll({ url: tab.url });
      processPageCookies(tabId, cookies, url.hostname);
    } catch (_) {}
  }
});

browser.tabs.onRemoved.addListener((tabId) => {
  delete tabData[tabId];
});

// ── Cookie helpers ────────────────────────────────────────────────────────────
const SUPERCOOKIE_NAMES = [
  '__utmz', '__utma', '__utmb', '__utmc',
  '_ga', '_gid', '_fbp', '_fbc',
  'IDE', 'NID', 'DSID', '_gcl_au',
  'ANID', 'VISITOR_INFO1_LIVE',
  'SID', 'HSID', 'SSID', 'APISID', 'SAPISID'
];

function isSupercookie(cookie) {
  return SUPERCOOKIE_NAMES.some(
    name => cookie.name === name || cookie.name.startsWith(name + '_')
  );
}

function processPageCookies(tabId, cookies, pageHost) {
  if (!tabData[tabId]) return;

  // Reset cookie lists (avoid duplication on re-load)
  tabData[tabId].cookies = {
    all: [], firstParty: [], thirdParty: [], session: [], persistent: [], supercookies: []
  };

  cookies.forEach(cookie => {
    const domain = cookie.domain.replace(/^\./, '');
    const isThirdParty = !isSameParty(domain, pageHost);
    const supercookie  = isSupercookie(cookie);

    const info = {
      name:           cookie.name,
      domain:         cookie.domain,
      secure:         cookie.secure,
      httpOnly:       cookie.httpOnly,
      sameSite:       cookie.sameSite,
      session:        cookie.session,
      expirationDate: cookie.expirationDate,
      isThirdParty,
      isSupercookie:  supercookie
    };

    tabData[tabId].cookies.all.push(info);
    if (isThirdParty) tabData[tabId].cookies.thirdParty.push(info);
    else              tabData[tabId].cookies.firstParty.push(info);
    if (cookie.session) tabData[tabId].cookies.session.push(info);
    else                tabData[tabId].cookies.persistent.push(info);
    if (supercookie)    tabData[tabId].cookies.supercookies.push(info);
  });
}

// ── Domain helpers ────────────────────────────────────────────────────────────
function getBaseDomain(hostname) {
  if (!hostname) return '';
  const parts = hostname.split('.');
  return parts.length <= 2 ? hostname : parts.slice(-2).join('.');
}

function isSameParty(h1, h2) {
  if (!h1 || !h2) return false;
  return getBaseDomain(h1) === getBaseDomain(h2);
}

// Known tracking / ad / analytics domains
const TRACKER_DOMAINS = new Set([
  'doubleclick.net', 'googlesyndication.com', 'googletagmanager.com',
  'googletagservices.com', 'google-analytics.com', 'adservice.google.com',
  'connect.facebook.net', 'facebook.com',
  'scorecardresearch.com', 'quantserve.com',
  'adnxs.com', 'adsrvr.org', 'rubiconproject.com',
  'openx.net', 'pubmatic.com', 'criteo.com', 'criteo.net',
  'taboola.com', 'outbrain.com', 'addthis.com',
  'moatads.com', 'adsafeprotected.com',
  'hotjar.com', 'mouseflow.com', 'fullstory.com',
  'segment.com', 'segment.io',
  'amplitude.com', 'mixpanel.com',
  'twitter.com', 'ads-twitter.com', 'analytics.twitter.com'
]);

function isKnownTracker(hostname) {
  for (const domain of TRACKER_DOMAINS) {
    if (hostname === domain || hostname.endsWith('.' + domain)) return true;
  }
  return false;
}

// Cookie-sync URL parameter patterns (UID passing between domains)
const COOKIE_SYNC_PARAMS = [
  'uid', 'uuid', 'user_id', 'userid', 'visitor_id', 'visitorid',
  'gdpr_consent', 'partner_uid', 'id5id', 'pubcid', 'tdid', 'ttd_id'
];

function hasCookieSyncParams(url) {
  try {
    const params = new URL(url).searchParams;
    return COOKIE_SYNC_PARAMS.some(p => params.has(p));
  } catch (_) {
    return false;
  }
}

// ── webRequest: third-party connection tracking ───────────────────────────────
browser.webRequest.onCompleted.addListener(
  (details) => {
    const { tabId, url, type } = details;
    if (tabId < 0 || !url.startsWith('http')) return;
    if (!tabData[tabId]) initTabData(tabId);

    try {
      const reqHost  = new URL(url).hostname;
      const pageHost = tabData[tabId].pageHost;

      if (pageHost && !isSameParty(reqHost, pageHost)) {
        const suspicious  = isKnownTracker(reqHost);
        const cookieSync  = hasCookieSyncParams(url);

        // Deduplicate by host+type
        const alreadyLogged = tabData[tabId].thirdPartyRequests.some(
          r => r.host === reqHost && r.type === type
        );
        if (!alreadyLogged) {
          tabData[tabId].thirdPartyRequests.push({
            url,
            host:       reqHost,
            type,
            statusCode: details.statusCode,
            suspicious,
            cookieSync,
            timestamp:  Date.now()
          });
        }
      }
    } catch (_) {}
  },
  { urls: ['<all_urls>'] }
);

// ── webRequest: redirect / hijacking detection ────────────────────────────────
browser.webRequest.onBeforeRedirect.addListener(
  (details) => {
    const { tabId, url, redirectUrl, type } = details;
    if (tabId < 0) return;
    if (!tabData[tabId]) initTabData(tabId);

    if (type === 'main_frame') {
      try {
        const fromHost = new URL(url).hostname;
        const toHost   = new URL(redirectUrl).hostname;

        if (!isSameParty(fromHost, toHost)) {
          tabData[tabId].hijacking.redirections.push({
            from:      url,
            to:        redirectUrl,
            fromHost,
            toHost,
            timestamp: Date.now()
          });
        }
      } catch (_) {}
    }
  },
  { urls: ['<all_urls>'] }
);

// ── Message handler (from content script and popup) ───────────────────────────
browser.runtime.onMessage.addListener((message, sender) => {
  const tabId = sender.tab ? sender.tab.id : null;

  switch (message.type) {

    case 'PAGE_HOST':
      if (tabId && tabData[tabId]) {
        tabData[tabId].pageHost = message.host;
        tabData[tabId].pageUrl  = message.url;
      }
      break;

    case 'STORAGE_DATA':
      if (tabId && tabData[tabId]) {
        tabData[tabId].storage = message.data;
      }
      break;

    case 'FINGERPRINT_DETECTED':
      if (tabId && tabData[tabId]) {
        const cat = message.category; // 'canvas' | 'webgl' | 'audio'
        if (tabData[tabId].fingerprinting[cat]) {
          // Deduplicate by method
          const exists = tabData[tabId].fingerprinting[cat].some(
            e => e.method === message.method
          );
          if (!exists) {
            tabData[tabId].fingerprinting[cat].push({
              method:    message.method,
              details:   message.details,
              timestamp: Date.now()
            });
          }
        }
      }
      break;

    case 'SUSPICIOUS_SCRIPT':
      if (tabId && tabData[tabId]) {
        const already = tabData[tabId].hijacking.suspiciousScripts.some(
          s => s.src === message.data.src
        );
        if (!already) {
          tabData[tabId].hijacking.suspiciousScripts.push(message.data);
        }
      }
      break;

    case 'GET_TAB_DATA':
      return Promise.resolve(tabData[message.tabId] || null);
  }
});
