/**
 * AETHER Shield — MV3 Background Service Worker
 * Polls & caches api/blocklist.php (+ local seed rules) in chrome.storage.local,
 * triggers full-page block interstitials on reported/spamming domains, and
 * provides right-click Scan Link / Selection / Page / Report to AETHER.
 */

'use strict';

const DEFAULT_API_BASE = 'http://localhost/p1/aether-lab/api';
const SEED_BLOCKS = [
  { domain: 'doc-sign-aether.cloud', category: 'phishing', reason: 'AETHER POC seed rule' },
  { domain: 'sso-verify-token.net', category: 'phishing', reason: 'AETHER POC seed rule' },
  { domain: 'express-track.info', category: 'smishing', reason: 'AETHER POC seed rule' },
  { domain: 'xn--pple-43d.com', category: 'impersonation', reason: 'IDN punycode homograph' },
];

const bypassDomains = new Set();

async function getApiBase() {
  const s = await chrome.storage.sync.get({ apiBase: DEFAULT_API_BASE });
  return String(s.apiBase || DEFAULT_API_BASE).replace(/\/+$/, '');
}

async function refreshBlocklist() {
  const apiBase = await getApiBase();
  try {
    const res = await fetch(`${apiBase}/blocklist.php`);
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const data = await res.json();
    const list = Array.isArray(data.domains) && data.domains.length > 0 ? data.domains : SEED_BLOCKS;
    await chrome.storage.local.set({ blocklist: list, blocklistUpdatedAt: Date.now(), backendOnline: true });
    return list;
  } catch (_) {
    const existing = await chrome.storage.local.get({ blocklist: SEED_BLOCKS });
    const list = Array.isArray(existing.blocklist) && existing.blocklist.length > 0 ? existing.blocklist : SEED_BLOCKS;
    await chrome.storage.local.set({ blocklist: list, backendOnline: false });
    return list;
  }
}

async function matchBlockedDomain(urlStr) {
  let host = '';
  try {
    host = new URL(urlStr).hostname.toLowerCase().replace(/\.$/, '');
  } catch (_) {
    return null;
  }
  if (!host || host === 'localhost' || host === '127.0.0.1' || bypassDomains.has(host)) {
    return null;
  }
  const store = await chrome.storage.local.get({ blocklist: SEED_BLOCKS });
  const list = Array.isArray(store.blocklist) ? store.blocklist : SEED_BLOCKS;
  for (const item of list) {
    const d = String(item.domain || '').toLowerCase().replace(/\.$/, '');
    if (d && (host === d || host.endsWith('.' + d))) {
      return item;
    }
  }
  return null;
}

async function logToAether(input, source = 'extension') {
  const apiBase = await getApiBase();
  try {
    const res = await fetch(`${apiBase}/scan.php`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Aether-Source': source },
      body: JSON.stringify({ input, source }),
    });
    const data = await res.json();
    return { ok: true, synced: Boolean(data.ok), scan: data.scan || null };
  } catch (_) {
    return { ok: false, synced: false, scan: null };
  }
}

chrome.runtime.onInstalled.addListener(() => {
  refreshBlocklist();
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({ id: 'aether-scan-link', title: 'AETHER: Scan Link', contexts: ['link'] });
    chrome.contextMenus.create({ id: 'aether-scan-selection', title: 'AETHER: Scan Selection', contexts: ['selection'] });
    chrome.contextMenus.create({ id: 'aether-scan-page', title: 'AETHER: Scan Current Page', contexts: ['page'] });
    chrome.contextMenus.create({ id: 'aether-report-page', title: 'AETHER: Report & Block Domain', contexts: ['page', 'link'] });
  });
});

// Periodic refresh every 15 minutes
chrome.runtime.onStartup.addListener(refreshBlocklist);

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  const target = info.linkUrl || info.selectionText || (tab ? tab.url : '');
  if (!target) return;

  if (info.menuItemId === 'aether-report-page') {
    const apiBase = await getApiBase();
    try {
      await fetch(`${apiBase}/block.php`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'block', domain: target, category: 'phishing', reason: 'Reported via AETHER Shield extension' }),
      });
      await refreshBlocklist();
    } catch (_) {}
    if (tab && tab.id) {
      chrome.tabs.sendMessage(tab.id, { type: 'AETHER_WARNING', title: 'Domain Reported to AETHER', detail: target }).catch(() => {});
    }
    return;
  }

  const outcome = await logToAether(target, 'context_menu');
  if (tab && tab.id) {
    const label = outcome.scan ? `${outcome.scan.verdict} (${outcome.scan.score}/100)` : 'Backend Offline — Check Locally';
    chrome.tabs.sendMessage(tab.id, { type: 'AETHER_WARNING', title: `AETHER Scan: ${label}`, detail: target.slice(0, 120) }).catch(() => {});
  }
});

// Check every navigation against cached blocklist
chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status !== 'loading' && changeInfo.status !== 'complete') return;
  if (!tab.url || !/^https?:\/\//i.test(tab.url)) return;

  const hit = await matchBlockedDomain(tab.url);
  if (hit) {
    chrome.action.setBadgeText({ tabId, text: '!' });
    chrome.action.setBadgeBackgroundColor({ tabId, color: '#f43f5e' });
    chrome.tabs.sendMessage(tabId, { type: 'AETHER_BLOCK', url: tab.url, rule: hit }).catch(() => {});
    if (changeInfo.status === 'complete') {
      logToAether(tab.url, 'extension');
    }
  } else {
    chrome.action.setBadgeText({ tabId, text: '' });
  }
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || !msg.type) return false;

  if (msg.type === 'AETHER_CHECK_URL') {
    matchBlockedDomain(msg.url || '').then((hit) => sendResponse({ hit }));
    return true;
  }
  if (msg.type === 'AETHER_BYPASS') {
    try {
      const host = new URL(msg.url).hostname.toLowerCase().replace(/\.$/, '');
      bypassDomains.add(host);
    } catch (_) {}
    sendResponse({ ok: true });
    return false;
  }
  if (msg.type === 'AETHER_REFRESH_LIST') {
    refreshBlocklist().then((list) => sendResponse({ ok: true, count: list.length }));
    return true;
  }
  if (msg.type === 'AETHER_QUICK_SCAN') {
    logToAether(msg.input || '', 'extension').then(sendResponse);
    return true;
  }
  return false;
});
