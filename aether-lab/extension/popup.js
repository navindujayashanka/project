/**
 * AETHER Shield — Popup Controller
 * Features:
 *   - Session auth sync via api/auth_status.php (login once on main website)
 *   - Current-tab screenshot capture (chrome.tabs.captureVisibleTab)
 *   - Active-tab selected text grab (chrome.scripting.executeScript)
 *   - Multipart AI scan & screenshot upload (auto-saved to user history)
 *   - One-click Report & Block Domain (blocks youtube.com / www.youtube.com etc.)
 *   - Zero annoying sounds (completely silent!)
 */

'use strict';

const DEFAULT_API_BASE = 'http://localhost/p1/aether-lab/api';
const $ = (id) => document.getElementById(id);

let apiBase = DEFAULT_API_BASE;
let currentTab = null;
let capturedDataUrl = '';

function dashboardUrlFromApi(base) {
  return base.replace(/\/api\/?$/, '/public/dashboard.php');
}

function dataUrlToBlob(dataUrl) {
  const parts = dataUrl.split(',');
  const mimeMatch = parts[0].match(/:(.*?);/);
  const mime = mimeMatch ? mimeMatch[1] : 'image/png';
  const bin = atob(parts[1]);
  const arr = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
  return new Blob([arr], { type: mime });
}

function showResult(text, color) {
  const box = $('scanOut');
  box.textContent = text;
  box.style.borderColor = color || 'rgba(0,240,255,0.35)';
  box.classList.remove('hidden');
}

async function checkAuthAndLoad() {
  const cfg = await chrome.storage.sync.get({ apiBase: DEFAULT_API_BASE });
  apiBase = String(cfg.apiBase || DEFAULT_API_BASE).replace(/\/+$/, '');
  $('apiBaseInput').value = apiBase;

  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  currentTab = tabs && tabs[0] ? tabs[0] : null;
  if (currentTab) $('tabUrl').textContent = currentTab.url || 'Current tab';

  try {
    const res = await fetch(`${apiBase}/auth_status.php`, { credentials: 'include' });
    const data = await res.json();
    if (!data.ok || !data.authenticated) {
      $('syncState').textContent = 'LOGIN NEEDED';
      $('loginGate').classList.remove('hidden');
      $('mainWorkspace').classList.add('hidden');
      return;
    }

    $('syncState').textContent = 'SYNCED';
    $('loginGate').classList.add('hidden');
    $('mainWorkspace').classList.remove('hidden');
    $('userLabel').textContent = `Hi, ${data.user.name}`;
  } catch (_) {
    $('syncState').textContent = 'OFFLINE';
    $('loginGate').classList.remove('hidden');
    $('mainWorkspace').classList.add('hidden');
    return;
  }

  const store = await chrome.storage.local.get({ blocklist: [] });
  $('ruleCount').textContent = `${Array.isArray(store.blocklist) ? store.blocklist.length : 0} blocked`;
}

async function runExtensionScan(alsoBlock) {
  const input = $('descInput').value.trim() || (currentTab && currentTab.url ? currentTab.url : '');
  if (!input && !capturedDataUrl) {
    showResult('Add text/description or capture a screenshot first.', '#f59e0b');
    return;
  }

  $('scanBtn').disabled = true;
  $('reportBlockBtn').disabled = true;
  showResult('Analyzing with AETHER AI…');

  try {
    const fd = new FormData();
    fd.append('input', input);
    fd.append('source', 'extension');
    if (capturedDataUrl) {
      fd.append('image', dataUrlToBlob(capturedDataUrl), 'extension_capture.png');
    }

    const res = await fetch(`${apiBase}/scan.php`, {
      method: 'POST',
      body: fd,
      credentials: 'include',
    });
    const data = await res.json();
    if (!res.ok || !data.ok) {
      showResult(data.error || 'Scan failed.', '#f43f5e');
      return;
    }

    const scan = data.scan;
    const verdictColor = scan.verdict === 'MALICIOUS' ? '#f43f5e' : scan.verdict === 'SUSPICIOUS' ? '#f59e0b' : '#10b981';

    if (alsoBlock && currentTab && currentTab.url && /^https?:\/\//i.test(currentTab.url)) {
      const domain = new URL(currentTab.url).hostname.replace(/^www\./, '');
      await fetch(`${apiBase}/block.php`, {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          action: 'block',
          domain,
          category: 'phishing',
          reason: $('descInput').value.trim() || `Reported from extension (${scan.public_id})`,
          public_id: scan.public_id,
        }),
      });
      chrome.runtime.sendMessage({ type: 'AETHER_REFRESH_LIST' });
      showResult(`Reported & Blocked ${domain}! Score: ${scan.score}/100 (${scan.verdict}) · Alert sent to everyone.`, '#f43f5e');
    } else {
      showResult(`${scan.verdict} (${scan.score}/100) · ${scan.provider_used} · Saved to your history (${scan.public_id})`, verdictColor);
    }
  } catch (_) {
    showResult('Could not reach AETHER server. Check URL settings.', '#f43f5e');
  } finally {
    $('scanBtn').disabled = false;
    $('reportBlockBtn').disabled = false;
  }
}

document.addEventListener('DOMContentLoaded', () => {
  checkAuthAndLoad();

  $('toggleCfgBtn').addEventListener('click', () => $('cfgCard').classList.toggle('hidden'));
  $('saveCfgBtn').addEventListener('click', async () => {
    const val = $('apiBaseInput').value.trim().replace(/\/+$/, '');
    if (!val) return;
    await chrome.storage.sync.set({ apiBase: val });
    $('cfgCard').classList.add('hidden');
    checkAuthAndLoad();
  });

  $('openLoginBtn').addEventListener('click', () => {
    chrome.tabs.create({ url: dashboardUrlFromApi(apiBase) });
  });
  $('recheckAuthBtn').addEventListener('click', checkAuthAndLoad);

  $('captureBtn').addEventListener('click', () => {
    chrome.tabs.captureVisibleTab(null, { format: 'png' }, (dataUrl) => {
      if (chrome.runtime.lastError || !dataUrl) {
        showResult('Cannot capture this restricted browser page.', '#f59e0b');
        return;
      }
      capturedDataUrl = dataUrl;
      $('shotPreview').src = dataUrl;
      $('shotPreview').classList.remove('hidden');
      showResult('Screenshot captured & ready for AI analysis.', '#00f0ff');
    });
  });

  $('grabTextBtn').addEventListener('click', async () => {
    if (!currentTab || !currentTab.id) return;
    try {
      const results = await chrome.scripting.executeScript({
        target: { tabId: currentTab.id },
        func: () => (window.getSelection ? window.getSelection().toString() : ''),
      });
      const sel = results && results[0] && results[0].result ? String(results[0].result).trim() : '';
      if (sel) {
        $('descInput').value = sel.slice(0, 1000);
        showResult('Selected text imported from page.', '#00f0ff');
      } else {
        showResult('Highlight some text on the page first, then click Grab Selection.', '#f59e0b');
      }
    } catch (_) {
      showResult('Cannot read text on this restricted browser page.', '#f59e0b');
    }
  });

  $('scanBtn').addEventListener('click', () => runExtensionScan(false));
  $('reportBlockBtn').addEventListener('click', () => runExtensionScan(true));

  $('openDashBtn').addEventListener('click', () => {
    chrome.tabs.create({ url: dashboardUrlFromApi(apiBase) });
  });
  $('refreshBtn').addEventListener('click', () => {
    chrome.runtime.sendMessage({ type: 'AETHER_REFRESH_LIST' }, (res) => {
      if (res && res.ok) {
        $('ruleCount').textContent = `${res.count} blocked`;
        showResult(`Blocklist synced (${res.count} active domains).`, '#10b981');
      }
    });
  });
});
