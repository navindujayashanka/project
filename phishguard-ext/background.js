/**
 * PhishGuard Lens — MV3 Background Service Worker
 * Brand: Swift Studios | Event: CONNEXION '26 Stage 01
 *
 * Features:
 *   - Fast deterministic local URL scoring (zero network latency)
 *   - Tab warning cache stored in memory + chrome.storage.local
 *   - Context menu ("Scan selection with PhishGuard Lens")
 *   - Syncs incidents to aegis-web/api/scan.php with clean Local Fallback
 */

'use strict';

const DEFAULT_API_BASE = 'http://localhost/p1/aegis-web/api';
const RISKY_TLDS = new Set([
  'zip', 'mov', 'top', 'xyz', 'click', 'tk', 'ml', 'ga', 'cf', 'gq',
  'rest', 'icu', 'work', 'support', 'buzz', 'fit'
]);
const BRAND_TOKENS = [
  'paypal', 'paypa1', 'microsoft', 'micros0ft', 'google', 'g00gle',
  'apple', 'app1e', 'amazon', 'netflix', 'github', 'sbi', 'hdfc',
  'icici', 'bank', 'login', 'verify', 'secure', 'wallet', 'account'
];
const SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'rb.gy', 'is.gd', 'cutt.ly'];

const tabCache = new Map();

async function getApiBase() {
  const data = await chrome.storage.sync.get({ apiBase: DEFAULT_API_BASE });
  return String(data.apiBase || DEFAULT_API_BASE).replace(/\/+$/, '');
}

function localScoreUrl(rawInput) {
  const input = String(rawInput || '').trim();
  const signals = [];
  let score = 0;

  let urlStr = input;
  if (!/^https?:\/\//i.test(urlStr)) {
    const urlMatch = input.match(/https?:\/\/[^\s<>"']+/i);
    if (urlMatch) urlStr = urlMatch[0];
  }

  let parsed = null;
  try {
    parsed = new URL(urlStr);
  } catch (_) {
    parsed = null;
  }

  if (parsed && (parsed.protocol === 'http:' || parsed.protocol === 'https:')) {
    const host = parsed.hostname.toLowerCase();
    const parts = host.split('.');
    const tld = parts[parts.length - 1] || '';

    if (parsed.username || parsed.password || urlStr.includes('@')) {
      signals.push({ code: 'AT_TRICK', label: 'Embedded @ userinfo trick', weight: 35 });
      score += 35;
    }
    if (host.includes('xn--')) {
      signals.push({ code: 'PUNYCODE_IDN', label: 'Punycode / IDN homograph cue', weight: 35 });
      score += 35;
    }
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':')) {
      signals.push({ code: 'IP_HOST', label: 'Raw IP address host', weight: 32 });
      score += 32;
    }
    if (RISKY_TLDS.has(tld)) {
      signals.push({ code: 'RISKY_TLD', label: `High-risk TLD (.${tld})`, weight: 18 });
      score += 18;
    }
    if (parts.length >= 4 && !/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
      signals.push({ code: 'SUBDOMAIN_DEPTH', label: 'Deep subdomain chain', weight: 16 });
      score += 16;
    }

    const matchedBrands = BRAND_TOKENS.filter((kw) => host.includes(kw));
    if (matchedBrands.length >= 2 || (matchedBrands.length === 1 && host.includes('-'))) {
      signals.push({ code: 'BRAND_SPOOF', label: 'Suspicious brand/auth tokens', weight: 24 });
      score += 24;
    }
    if (SHORTENERS.some((s) => host === s || host.endsWith('.' + s))) {
      signals.push({ code: 'URL_SHORTENER', label: 'Masked shortened URL', weight: 20 });
      score += 20;
    }
    if (parsed.protocol === 'http:' && host !== 'localhost' && host !== '127.0.0.1') {
      signals.push({ code: 'INSECURE_HTTP', label: 'Plaintext HTTP transport', weight: 12 });
      score += 12;
    }
    const pq = (parsed.pathname + parsed.search).toLowerCase();
    if (/(otp|verify|suspend|unlock|password|signin|kyc|refund|invoice|urgent)/.test(pq)) {
      signals.push({ code: 'URGENCY_PATH', label: 'Credential/OTP path tokens', weight: 14 });
      score += 14;
    }
  }

  const lower = input.toLowerCase();
  if (/(within\s+\d+\s*(min|hour|hr)|immediately|act now|final notice|account (will be )?(suspended|locked|frozen))/.test(lower)) {
    signals.push({ code: 'URGENCY_PRESSURE', label: 'Urgent countdown / threat cue', weight: 18 });
    score += 18;
  }
  if (/(share|send|enter|confirm)\s+(your\s+)?(otp|pin|cvv|passcode|password)/.test(lower)) {
    signals.push({ code: 'OTP_HARVEST', label: 'Credential / OTP request', weight: 28 });
    score += 28;
  }

  score = Math.min(100, score);
  const level = score >= 70 ? 'HIGH RISK' : score >= 35 ? 'MODERATE' : 'LOW RISK';

  return {
    track: 'phishing',
    score,
    level,
    input_preview: input.slice(0, 180),
    signals,
    mode: 'local-fallback',
  };
}

async function syncScanToBackend({ track = 'phishing', input, source = 'extension' }) {
  const apiBase = await getApiBase();
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 3200);

  try {
    const res = await fetch(`${apiBase}/scan.php`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Aegis-Source': source,
        'X-Aegis-Extension-Version': '1.0.0',
      },
      body: JSON.stringify({ track, source, input, persist: true }),
      signal: controller.signal,
    });
    clearTimeout(timeout);

    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }
    const data = await res.json();
    if (!data.ok || !data.incident) {
      throw new Error(data.error || 'Malformed backend response');
    }

    await chrome.storage.local.set({
      lastBackendStatus: { online: true, ts: Date.now(), apiBase },
    });

    return {
      ok: true,
      mode: data.persisted ? 'backend-synced' : 'backend-score-only',
      incident: data.incident,
    };
  } catch (_) {
    clearTimeout(timeout);
    const localResult = localScoreUrl(input);

    const store = await chrome.storage.local.get({ offlineQueue: [] });
    const queue = Array.isArray(store.offlineQueue) ? store.offlineQueue : [];
    queue.unshift({
      track,
      source,
      input_preview: localResult.input_preview,
      score: localResult.score,
      level: localResult.level,
      ts: Date.now(),
    });

    await chrome.storage.local.set({
      offlineQueue: queue.slice(0, 20),
      lastBackendStatus: { online: false, ts: Date.now(), apiBase },
    });

    return {
      ok: true,
      mode: 'local-fallback',
      incident: localResult,
    };
  }
}

function updateBadge(tabId, result) {
  if (!tabId) return;
  if (result.score >= 70) {
    chrome.action.setBadgeText({ tabId, text: '!' });
    chrome.action.setBadgeBackgroundColor({ tabId, color: '#ef4444' });
  } else if (result.score >= 35) {
    chrome.action.setBadgeText({ tabId, text: '?' });
    chrome.action.setBadgeBackgroundColor({ tabId, color: '#f59e0b' });
  } else {
    chrome.action.setBadgeText({ tabId, text: '' });
  }
}

// Setup context menu on install
chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: 'pg-scan-selection',
      title: 'Scan selection with PhishGuard Lens',
      contexts: ['selection'],
    });
    chrome.contextMenus.create({
      id: 'pg-scan-link',
      title: 'Check link with PhishGuard Lens',
      contexts: ['link'],
    });
  });
});

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  const target = info.menuItemId === 'pg-scan-link' ? info.linkUrl : info.selectionText;
  if (!target) return;

  const outcome = await syncScanToBackend({
    track: 'phishing',
    input: target,
    source: 'context_menu',
  });

  if (tab && tab.id) {
    tabCache.set(tab.id, outcome);
    updateBadge(tab.id, outcome.incident);
    try {
      await chrome.tabs.sendMessage(tab.id, {
        type: 'PG_SHOW_BANNER',
        payload: { ...outcome.incident, mode: outcome.mode },
      });
    } catch (_) {
      // Content script may not be injected on non-allowlisted tabs
    }
  }
});

// Fast URL check on tab navigation completion
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status !== 'complete' || !tab.url) return;
  if (!/^https?:\/\//i.test(tab.url)) return;

  const localResult = localScoreUrl(tab.url);
  tabCache.set(tabId, { ok: true, mode: 'local-fast', incident: localResult });
  updateBadge(tabId, localResult);
});

chrome.tabs.onRemoved.addListener((tabId) => {
  tabCache.delete(tabId);
});

// Messages from popup.js and content.js
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || !message.type) return false;

  if (message.type === 'PG_GET_TAB_RESULT') {
    const tabId = message.tabId;
    const url = message.url || '';
    const cached = tabCache.get(tabId);
    if (cached) {
      sendResponse(cached);
    } else {
      sendResponse({ ok: true, mode: 'local-fast', incident: localScoreUrl(url) });
    }
    return false;
  }

  if (message.type === 'PG_SCAN_INPUT') {
    syncScanToBackend({
      track: message.track || 'phishing',
      input: message.input || '',
      source: message.source || 'extension',
    }).then((outcome) => {
      if (sender.tab && sender.tab.id) {
        tabCache.set(sender.tab.id, outcome);
        updateBadge(sender.tab.id, outcome.incident);
      } else if (message.tabId) {
        tabCache.set(message.tabId, outcome);
        updateBadge(message.tabId, outcome.incident);
      }
      sendResponse(outcome);
    });
    return true;
  }

  if (message.type === 'PG_WEBMAIL_CUES') {
    const localResult = localScoreUrl(message.snippet || '');
    if (localResult.score >= 35 && sender.tab && sender.tab.id) {
      updateBadge(sender.tab.id, localResult);
      sendResponse({ shouldWarn: true, result: localResult });
    } else {
      sendResponse({ shouldWarn: false, result: localResult });
    }
    return false;
  }

  return false;
});
