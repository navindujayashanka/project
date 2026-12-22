/**
 * AETHER Shield — Content Script
 * Renders:
 *   1. Full-page AETHER Block Interstitial (closed Shadow DOM) on reported/spam domains
 *      with "Return to Safety" primary action and optional analyst/demo bypass.
 *   2. Non-blocking warning toast for context-menu scans.
 */

(() => {
  'use strict';

  const BLOCK_ID = 'aether-block-interstitial';
  const TOAST_ID = 'aether-scan-toast';

  function showBlockInterstitial(url, rule) {
    if (document.getElementById(BLOCK_ID)) return;

    const host = document.createElement('div');
    host.id = BLOCK_ID;
    host.style.cssText = 'position:fixed;inset:0;z-index:2147483647;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;';
    const shadow = host.attachShadow({ mode: 'closed' });

    const style = document.createElement('style');
    style.textContent = `
      .backdrop {
        position: fixed; inset: 0;
        background: radial-gradient(circle at 20% 20%, rgba(244,63,94,0.22), transparent 55%),
                    radial-gradient(circle at 80% 80%, rgba(139,92,246,0.2), transparent 55%),
                    #050508;
        color: #e2e8f0;
        display: grid; place-items: center; padding: 24px;
      }
      .card {
        max-width: 520px; width: 100%;
        background: rgba(12,12,20,0.88);
        border: 1px solid rgba(244,63,94,0.45);
        border-radius: 22px; padding: 28px;
        box-shadow: 0 30px 70px rgba(0,0,0,0.75);
      }
      .kicker { font-family: ui-monospace, monospace; font-size: 11px; letter-spacing: 0.14em; color: #f43f5e; margin-bottom: 8px; }
      h1 { margin: 0 0 10px; font-size: 24px; color: #fff; }
      p { margin: 0 0 14px; font-size: 14px; line-height: 1.55; color: #cbd5e1; }
      .meta {
        font-family: ui-monospace, monospace; font-size: 12px;
        background: rgba(255,255,255,0.04); border: 1px solid rgba(255,255,255,0.1);
        border-radius: 12px; padding: 12px; margin-bottom: 18px; word-break: break-all; color: #94a3b8;
      }
      .actions { display: flex; gap: 10px; flex-wrap: wrap; }
      button {
        border-radius: 999px; padding: 10px 18px; font-size: 13px; font-weight: 600; cursor: pointer;
        border: 1px solid rgba(255,255,255,0.16); background: rgba(255,255,255,0.06); color: #cbd5e1;
      }
      .safe {
        background: linear-gradient(135deg, rgba(0,240,255,0.25), rgba(139,92,246,0.32));
        border-color: rgba(0,240,255,0.55); color: #fff;
      }
    `;

    const backdrop = document.createElement('div');
    backdrop.className = 'backdrop';
    const card = document.createElement('div');
    card.className = 'card';

    const kicker = document.createElement('div');
    kicker.className = 'kicker';
    kicker.textContent = '// AETHER SHIELD INTERCEPT';

    const h1 = document.createElement('h1');
    h1.textContent = 'Reported Phishing or Spam Site Blocked';

    const p = document.createElement('p');
    p.textContent = 'This domain is listed on the AETHER Threat Lab blocklist. Navigating further may expose credentials or payment data.';

    const meta = document.createElement('div');
    meta.className = 'meta';
    meta.textContent = `Domain: ${rule.domain}\nCategory: ${rule.category || 'phishing'}\nReason: ${rule.reason || 'Reported threat'}`;

    const actions = document.createElement('div');
    actions.className = 'actions';

    const backBtn = document.createElement('button');
    backBtn.type = 'button';
    backBtn.className = 'safe';
    backBtn.textContent = 'Return to Safety';
    backBtn.addEventListener('click', () => {
      if (history.length > 1) history.back();
      else location.href = 'about:blank';
    });

    const bypassBtn = document.createElement('button');
    bypassBtn.type = 'button';
    bypassBtn.textContent = 'Analyst / Demo Bypass';
    bypassBtn.addEventListener('click', () => {
      chrome.runtime.sendMessage({ type: 'AETHER_BYPASS', url }, () => host.remove());
    });

    actions.append(backBtn, bypassBtn);
    card.append(kicker, h1, p, meta, actions);
    backdrop.appendChild(card);
    shadow.append(style, backdrop);
    (document.documentElement || document.body).appendChild(host);
  }

  function showWarningToast(title, detail) {
    const old = document.getElementById(TOAST_ID);
    if (old) old.remove();

    const host = document.createElement('div');
    host.id = TOAST_ID;
    host.style.cssText = 'position:fixed;top:16px;right:16px;z-index:2147483646;max-width:340px;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;';
    const shadow = host.attachShadow({ mode: 'closed' });

    const box = document.createElement('div');
    box.style.cssText = 'background:rgba(12,12,20,0.94);border:1px solid rgba(0,240,255,0.45);border-radius:14px;padding:12px 14px;color:#e2e8f0;box-shadow:0 16px 36px rgba(0,0,0,0.55);font-size:12px;';
    const t = document.createElement('div');
    t.style.cssText = 'font-weight:700;color:#00f0ff;margin-bottom:4px;';
    t.textContent = title;
    const d = document.createElement('div');
    d.style.cssText = 'color:#94a3b8;word-break:break-word;';
    d.textContent = detail;
    box.append(t, d);
    shadow.appendChild(box);
    document.documentElement.appendChild(host);
    setTimeout(() => host.remove(), 4500);
  }

  chrome.runtime.onMessage.addListener((msg) => {
    if (!msg) return;
    if (msg.type === 'AETHER_BLOCK' && msg.rule) {
      showBlockInterstitial(msg.url, msg.rule);
    } else if (msg.type === 'AETHER_WARNING') {
      showWarningToast(msg.title || 'AETHER Notice', msg.detail || '');
    }
  });

  // Self-check immediately at document_start
  chrome.runtime.sendMessage({ type: 'AETHER_CHECK_URL', url: location.href }, (res) => {
    if (!chrome.runtime.lastError && res && res.hit) {
      showBlockInterstitial(location.href, res.hit);
    }
  });
})();
