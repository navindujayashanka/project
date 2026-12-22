/**
 * PhishGuard Lens — Popup UI Controller
 * Uses textContent exclusively (XSS-safe).
 */

'use strict';

const DEFAULT_DASHBOARD_URL = 'http://localhost/p1/aegis-web/public/index.php';
const $ = (id) => document.getElementById(id);

let currentTab = null;

function colorForLevel(level) {
  if (level === 'HIGH RISK') return '#ef4444';
  if (level === 'MODERATE') return '#f59e0b';
  return '#22c55e';
}

function renderIncident(incident, mode) {
  const score = Number(incident.score || 0);
  const level = incident.level || 'LOW RISK';
  const color = colorForLevel(level);

  $('tabScore').textContent = String(score);
  $('tabScore').style.color = color;
  $('tabLevel').textContent = level;
  $('tabLevel').style.color = color;

  const ul = $('tabSignals');
  ul.replaceChildren();
  const signals = incident.signals || [];
  if (signals.length === 0) {
    const li = document.createElement('li');
    li.textContent = 'No heuristic risk cues triggered on this URL.';
    ul.appendChild(li);
  } else {
    signals.slice(0, 4).forEach((s) => {
      const li = document.createElement('li');
      li.textContent = s.label || s.code || 'Signal';
      ul.appendChild(li);
    });
  }

  const badge = $('backendBadge');
  badge.classList.remove('online', 'fallback');
  if (mode === 'backend-synced' || mode === 'backend-score-only') {
    badge.classList.add('online');
    badge.textContent = 'SOC Online';
  } else if (mode === 'local-fallback') {
    badge.classList.add('fallback');
    badge.textContent = 'Local Fallback';
  } else {
    badge.textContent = 'Fast Local';
  }
}

async function init() {
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  currentTab = tabs && tabs[0] ? tabs[0] : null;
  if (currentTab) {
    $('tabUrl').textContent = currentTab.url || 'Current tab';
    chrome.runtime.sendMessage(
      { type: 'PG_GET_TAB_RESULT', tabId: currentTab.id, url: currentTab.url || '' },
      (res) => {
        if (chrome.runtime.lastError || !res || !res.incident) return;
        renderIncident(res.incident, res.mode);
      }
    );
  }

  const statusData = await chrome.storage.local.get({ lastBackendStatus: null });
  if (statusData.lastBackendStatus) {
    const badge = $('backendBadge');
    badge.classList.remove('online', 'fallback');
    if (statusData.lastBackendStatus.online) {
      badge.classList.add('online');
      badge.textContent = 'SOC Online';
    } else {
      badge.classList.add('fallback');
      badge.textContent = 'Local Fallback';
    }
  }
}

$('syncTabBtn').addEventListener('click', () => {
  if (!currentTab || !currentTab.url) return;
  $('syncTabBtn').disabled = true;
  chrome.runtime.sendMessage(
    {
      type: 'PG_SCAN_INPUT',
      track: 'phishing',
      source: 'extension',
      input: currentTab.url,
      tabId: currentTab.id,
    },
    (res) => {
      $('syncTabBtn').disabled = false;
      if (chrome.runtime.lastError || !res || !res.incident) {
        $('quickStatus').textContent = 'Unable to scan current tab.';
        return;
      }
      renderIncident(res.incident, res.mode);
      $('quickStatus').textContent =
        res.mode === 'backend-synced'
          ? `Synced incident ${res.incident.public_id || ''}`
          : 'Backend unreachable — scored via Local Fallback.';
    }
  );
});

$('quickScanBtn').addEventListener('click', () => {
  const input = $('quickInput').value.trim();
  if (!input) {
    $('quickStatus').textContent = 'Enter a URL or snippet first.';
    return;
  }
  $('quickScanBtn').disabled = true;
  chrome.runtime.sendMessage(
    {
      type: 'PG_SCAN_INPUT',
      track: 'phishing',
      source: 'extension',
      input,
    },
    (res) => {
      $('quickScanBtn').disabled = false;
      if (chrome.runtime.lastError || !res || !res.incident) {
        $('quickStatus').textContent = 'Scan error.';
        return;
      }
      renderIncident(res.incident, res.mode);
      $('quickStatus').textContent =
        res.mode === 'backend-synced'
          ? `Saved ${res.incident.public_id || ''} (${res.incident.score}/100)`
          : `Local Fallback: ${res.incident.level} (${res.incident.score}/100)`;
    }
  );
});

$('openDashBtn').addEventListener('click', () => {
  chrome.tabs.create({ url: DEFAULT_DASHBOARD_URL });
});

document.addEventListener('DOMContentLoaded', init);
