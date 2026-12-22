/**
 * PhishGuard Lens — Read-Only Webmail Cue Scanner & Isolated Banner (#pg-banner)
 * Brand: Swift Studios | Event: CONNEXION '26 Stage 01
 *
 * Honest browser boundaries:
 *   - Read-only cue inspection inside supported webmail origins.
 *   - Renders an isolated Shadow DOM warning banner (#pg-banner).
 *   - Offers "Copy Report" and "Report to SOC" — NEVER fakes silent inbox deletion.
 */

(() => {
  'use strict';

  const BANNER_ID = 'pg-banner';
  let lastScannedHash = '';

  function buildBanner(payload) {
    const existing = document.getElementById(BANNER_ID);
    if (existing) existing.remove();

    const host = document.createElement('div');
    host.id = BANNER_ID;
    host.style.position = 'fixed';
    host.style.top = '16px';
    host.style.right = '16px';
    host.style.zIndex = '2147483647';
    host.style.maxWidth = '380px';
    host.style.fontFamily = '-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif';

    const shadow = host.attachShadow({ mode: 'closed' });

    const score = Number(payload.score || 0);
    const isHigh = score >= 70;
    const accent = isHigh ? '#ef4444' : score >= 35 ? '#f59e0b' : '#22c55e';
    const modeLabel = payload.mode === 'backend-synced' ? 'SOC Synced' : 'Local Fallback';

    const style = document.createElement('style');
    style.textContent = `
      .card {
        background: rgba(15, 23, 42, 0.92);
        backdrop-filter: blur(18px);
        -webkit-backdrop-filter: blur(18px);
        border: 1px solid ${accent}66;
        border-left: 4px solid ${accent};
        border-radius: 14px;
        color: #f1f5f9;
        padding: 14px 16px;
        box-shadow: 0 20px 44px rgba(0, 0, 0, 0.45);
        font-size: 13px;
        line-height: 1.4;
      }
      .top {
        display: flex;
        justify-content: space-between;
        align-items: center;
        gap: 8px;
        margin-bottom: 6px;
      }
      .title { font-weight: 700; font-size: 13px; color: #f8fafc; }
      .badge {
        font-size: 10px;
        font-weight: 700;
        padding: 2px 7px;
        border-radius: 999px;
        color: ${accent};
        border: 1px solid ${accent}66;
        background: ${accent}1a;
      }
      .meta { font-size: 11px; color: #94a3b8; margin-bottom: 8px; }
      .signals { margin: 0 0 10px; padding-left: 16px; font-size: 12px; color: #cbd5e1; }
      .actions { display: flex; gap: 6px; justify-content: flex-end; }
      button {
        border: 1px solid rgba(148, 163, 184, 0.25);
        border-radius: 8px;
        background: rgba(30, 41, 59, 0.85);
        color: #f8fafc;
        font-size: 11px;
        font-weight: 600;
        padding: 5px 10px;
        cursor: pointer;
      }
      button:hover { border-color: #38bdf8; }
      .primary { background: linear-gradient(135deg, #0ea5e9, #6366f1); border-color: transparent; }
    `;

    const card = document.createElement('div');
    card.className = 'card';

    const top = document.createElement('div');
    top.className = 'top';
    const title = document.createElement('span');
    title.className = 'title';
    title.textContent = `PhishGuard Lens · ${score}/100`;
    const badge = document.createElement('span');
    badge.className = 'badge';
    badge.textContent = payload.level || 'MODERATE';
    top.append(title, badge);

    const meta = document.createElement('div');
    meta.className = 'meta';
    meta.textContent = `POC Heuristic · ${modeLabel} · Read-only advisory`;

    const ul = document.createElement('ul');
    ul.className = 'signals';
    (payload.signals || []).slice(0, 3).forEach((s) => {
      const li = document.createElement('li');
      li.textContent = s.label || s.code || 'Risk cue';
      ul.appendChild(li);
    });

    const actions = document.createElement('div');
    actions.className = 'actions';

    const copyBtn = document.createElement('button');
    copyBtn.type = 'button';
    copyBtn.textContent = 'Copy Report';
    copyBtn.addEventListener('click', () => {
      const summary = `PhishGuard Lens Advisory (${payload.level}, ${score}/100)\nURL: ${location.href}\nCues: ${(payload.signals || []).map((s) => s.label).join('; ')}`;
      navigator.clipboard.writeText(summary).catch(() => {});
      copyBtn.textContent = 'Copied';
    });

    const reportBtn = document.createElement('button');
    reportBtn.type = 'button';
    reportBtn.className = 'primary';
    reportBtn.textContent = 'Report to SOC';
    reportBtn.addEventListener('click', () => {
      chrome.runtime.sendMessage({
        type: 'PG_SCAN_INPUT',
        track: 'phishing',
        source: 'webmail',
        input: `${location.href} ${(payload.input_preview || '').slice(0, 300)}`,
      }, (resp) => {
        if (resp && resp.ok) {
          reportBtn.textContent = resp.mode === 'backend-synced' ? 'Reported' : 'Queued Locally';
        }
      });
    });

    const dismissBtn = document.createElement('button');
    dismissBtn.type = 'button';
    dismissBtn.textContent = 'Dismiss';
    dismissBtn.addEventListener('click', () => host.remove());

    actions.append(copyBtn, reportBtn, dismissBtn);
    card.append(top, meta, ul, actions);
    shadow.append(style, card);
    document.documentElement.appendChild(host);
  }

  function scanVisibleWebmailCue() {
    const isWebmail = /(mail\.google\.com|outlook\.live\.com|outlook\.office\.com)/i.test(location.hostname);
    if (!isWebmail) return;

    const text = (document.body ? document.body.innerText : '').slice(0, 4000);
    if (!text) return;

    const cueHit = /(verify your account|account (will be )?suspended|confirm your otp|kyc update required|urgent action required)/i.test(text);
    if (!cueHit) return;

    const snippet = text.slice(0, 600);
    if (snippet.slice(0, 80) === lastScannedHash) return;
    lastScannedHash = snippet.slice(0, 80);

    chrome.runtime.sendMessage({
      type: 'PG_WEBMAIL_CUES',
      snippet,
    }, (response) => {
      if (chrome.runtime.lastError || !response || !response.shouldWarn) return;
      buildBanner({ ...response.result, mode: 'local-fallback' });
    });
  }

  chrome.runtime.onMessage.addListener((message) => {
    if (message && message.type === 'PG_SHOW_BANNER' && message.payload) {
      buildBanner(message.payload);
    }
  });

  // Gentle read-only check on webmail views (debounced)
  setTimeout(scanVisibleWebmailCue, 1800);
})();
