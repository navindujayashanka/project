/**
 * AETHER // Public Workbench Controller
 * Aurora Canvas + Glowing Cursor + Multipart Text/Image Scanner +
 * Block Domain & Authority Dispatch Packet + Threat Matrix + Simulator.
 * All dynamic DOM updates use textContent / createElement (XSS-safe).
 */

(() => {
  'use strict';

  const API_BASE = '../api';
  const $ = (id) => document.getElementById(id);

  let lastScan = null;
  let lastPacket = null;
  let selectedFile = null;
  let toastTimer = null;

  function toast(msg) {
    const el = $('toast');
    if (!el) return;
    el.textContent = msg;
    el.classList.remove('hidden');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add('hidden'), 3200);
  }

  /* 1. Ultra-Liquid Aurora Canvas (restrained cyan/violet obsidian palette) */
  function initAurora() {
    const canvas = $('aurora-canvas');
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    let w = (canvas.width = window.innerWidth);
    let h = (canvas.height = window.innerHeight);
    window.addEventListener('resize', () => {
      w = canvas.width = window.innerWidth;
      h = canvas.height = window.innerHeight;
    });

    const blobs = [
      { x: 0.24, y: 0.26, r: 0.36, color: 'rgba(0, 240, 255, 0.32)', phase: 0 },
      { x: 0.76, y: 0.28, r: 0.40, color: 'rgba(139, 92, 246, 0.34)', phase: 2.1 },
      { x: 0.50, y: 0.78, r: 0.34, color: 'rgba(0, 175, 255, 0.18)', phase: 4.2 },
    ];
    let t = 0;
    function frame() {
      t += 0.0045;
      ctx.clearRect(0, 0, w, h);
      blobs.forEach((b) => {
        const cx = (b.x + Math.sin(t + b.phase) * 0.13) * w;
        const cy = (b.y + Math.cos(t * 0.8 + b.phase) * 0.11) * h;
        const rad = b.r * Math.min(w, h) * (0.95 + Math.sin(t * 1.2 + b.phase) * 0.07);
        const g = ctx.createRadialGradient(cx, cy, 0, cx, cy, rad);
        g.addColorStop(0, b.color);
        g.addColorStop(1, 'rgba(5, 5, 8, 0)');
        ctx.fillStyle = g;
        ctx.beginPath();
        ctx.arc(cx, cy, rad, 0, Math.PI * 2);
        ctx.fill();
      });
      requestAnimationFrame(frame);
    }
    frame();
  }

  /* 2. Card Spotlight Borders (normal system cursor preserved) */
  function initCursor() {
    window.addEventListener('mousemove', (e) => {
      document.querySelectorAll('.liquid-card').forEach((card) => {
        const r = card.getBoundingClientRect();
        card.style.setProperty('--card-mouse-x', `${e.clientX - r.left}px`);
        card.style.setProperty('--card-mouse-y', `${e.clientY - r.top}px`);
      });
    });
  }

  /* 3. Image Drag & Drop Preview */
  function setFile(file) {
    if (!file) return;
    if (!['image/png', 'image/jpeg', 'image/webp'].includes(file.type)) {
      toast('Only PNG, JPEG, or WEBP images are allowed.');
      return;
    }
    if (file.size > 4 * 1024 * 1024) {
      toast('Image exceeds 4 MB limit.');
      return;
    }
    selectedFile = file;
    const reader = new FileReader();
    reader.onload = () => {
      $('imagePreview').src = String(reader.result);
      $('imagePreview').classList.remove('hidden');
      $('clearImageBtn').classList.remove('hidden');
    };
    reader.readAsDataURL(file);
  }

  function clearImage() {
    selectedFile = null;
    $('scanImage').value = '';
    $('imagePreview').classList.add('hidden');
    $('imagePreview').removeAttribute('src');
    $('clearImageBtn').classList.add('hidden');
  }

  /* 4. Render Threat Rating Result */
  function renderScanResult(scan) {
    lastScan = scan;
    lastPacket = null;
    $('dispatchBox').classList.add('hidden');
    $('downloadJsonBtn').classList.add('hidden');
    $('downloadTxtBtn').classList.add('hidden');

    const score = Number(scan.score || 0);
    const verdict = scan.verdict || 'SAFE';
    $('resScore').textContent = `${score}/100`;

    const vp = $('resVerdict');
    vp.textContent = verdict;
    vp.className = 'verdict-pill ' + (verdict === 'MALICIOUS' ? 'verdict-malicious' : verdict === 'SUSPICIOUS' ? 'verdict-suspicious' : 'verdict-safe');

    const modeTag = scan.is_fallback ? 'fallback' : 'live-ai';
    $('resMeta').textContent = `ID: ${scan.public_id} · Provider: ${scan.provider_used} (${modeTag}) · Cluster: ${scan.similarity_key}`;

    const ul = $('resSignals');
    ul.replaceChildren();
    (scan.signals || []).forEach((s) => {
      const li = document.createElement('li');
      li.className = 'signal-item';

      const flex = document.createElement('div');
      flex.className = 'signal-row-flex';

      const left = document.createElement('div');
      const strong = document.createElement('strong');
      strong.textContent = s.label || 'Signal';
      const span = document.createElement('span');
      span.textContent = s.detail || '';
      left.append(strong, span);

      const pill = document.createElement('span');
      const w = Number(s.weight ?? 0);
      pill.className = 'weight-pill ' + (s.severity === 'high' ? 'weight-high' : s.severity === 'medium' ? 'weight-med' : 'weight-safe');
      pill.textContent = w > 0 ? `+${w}` : String(w);

      flex.append(left, pill);
      li.appendChild(flex);
      ul.appendChild(li);
    });

    $('resActionText').textContent = scan.recommended_action || '';
    $('postActionBar').classList.remove('hidden');
    $('blockDomainBtn').classList.toggle('hidden', !scan.domain);
  }

  function downloadFile(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  /* 5. Interactive Simulator Data */
  const SIM_SCENARIOS = [
    {
      sender: 'elena.vance@aether-corp-sec.com',
      subject: 'Q4 Board Deck — Quick signature before 2PM EST',
      link: 'https://doc-sign-aether.cloud/review/99412',
      aiText: 'Hi Marcus, I just stepped out of the [Tokyo audit sync] and realized the Q4 Board Deck still needs sign-off before 2PM. I know you are swamped with [Project Helix], so I pre-filled your section.',
      humanText: 'DEAR EMPLOYEE, URGENT!! Your signature is [need imediately] for Q4 report. If you do not click in [10 minuts your account suspended].',
      aiClues: [
        { t: 'Flawless OSINT Context', d: 'References realistic internal projects scraped from LinkedIn/GitHub.' },
        { t: 'Lookalike Domain', d: 'Uses aether-corp-sec.com with zero spelling errors to evade filters.' },
      ],
      humanClues: [
        { t: 'Broken Grammar', d: 'Legacy typos like "need imediately" trip filters and human skepticism.' },
        { t: 'Aggressive Caps Panic', d: 'Unrealistic 10-minute suspension threat.' },
      ],
    },
    {
      sender: '+1 (800) 555-0194 // Courier Express',
      subject: 'SMS Intercept: Customs Clearance Hold',
      link: 'https://express-track.info/clearance?id=882',
      aiText: 'Hi there — your shipment [(#EXP-44921)] is cleared at customs pending a [$1.85 carrier surcharge]. Confirm delivery slot below.',
      humanText: 'FINAL WARNING: Your package is [HOLD AT WAREHOUSE]. Pay $15.00 [rite now or lose forever].',
      aiClues: [
        { t: 'Micro-Fee Bait', d: 'Tiny $1.85 fee lowers skepticism so targets enter card numbers quickly.' },
        { t: 'Clean Formatting', d: 'Mirrors legitimate logistics tracking notifications.' },
      ],
      humanClues: [
        { t: 'Overtly Fraudulent Tone', d: 'Broken syntax and oversized penalty demands.' },
      ],
    },
    {
      sender: 'security-noreply@workspace-verify.net',
      subject: 'New sign-in detected from Frankfurt, Germany',
      link: 'https://sso-verify-token.net/revoke-session',
      aiText: 'We noticed a new SSO login from [Chrome on macOS (Frankfurt, DE)]. If you [do not recognize this activity], revoke the session token below.',
      humanText: 'Alert!! [Hacker stole password!!] Click fast to [stop virus on your PC].',
      aiClues: [
        { t: 'Calm Official Tone', d: 'Copies exact phrasing used by Google/Okta/Microsoft security emails.' },
        { t: 'AiTM Proxy Link', d: 'Targets both password and live MFA session cookie.' },
      ],
      humanClues: [
        { t: 'Sensationalized Fear', d: 'Enterprise IT never claims a "virus on your PC" in login alerts.' },
      ],
    },
  ];

  let simIdx = 0;
  let simMode = 'ai';

  function appendHighlightedText(container, text, highlightClass) {
    container.replaceChildren();
    const parts = text.split(/(\[[^\]]+\])/g);
    parts.forEach((p) => {
      if (p.startsWith('[') && p.endsWith(']')) {
        const span = document.createElement('span');
        span.className = highlightClass;
        span.textContent = p.slice(1, -1);
        container.appendChild(span);
      } else {
        container.appendChild(document.createTextNode(p));
      }
    });
  }

  function renderSimulator() {
    const s = SIM_SCENARIOS[simIdx];
    $('simSender').textContent = s.sender;
    $('simSubject').textContent = s.subject;
    $('simLink').textContent = s.link;
    $('simRisk').textContent = simMode === 'ai' ? 'RISK: 96/100' : 'RISK: 42/100';
    appendHighlightedText($('simBody'), simMode === 'ai' ? s.aiText : s.humanText, simMode === 'ai' ? 'clue-active-ai' : 'clue-active-human');

    const wrap = $('simClues');
    wrap.replaceChildren();
    (simMode === 'ai' ? s.aiClues : s.humanClues).forEach((c) => {
      const div = document.createElement('div');
      div.className = 'clue-chip';
      const strong = document.createElement('strong');
      strong.style.display = 'block';
      strong.style.color = simMode === 'ai' ? '#c4b5fd' : '#00f0ff';
      strong.textContent = c.t;
      const p = document.createElement('span');
      p.style.color = '#94a3b8';
      p.textContent = c.d;
      div.append(strong, p);
      wrap.appendChild(div);
    });
  }

  document.addEventListener('DOMContentLoaded', () => {
    initAurora();
    initCursor();
    renderSimulator();

    // Light / Dark theme toggle (persisted)
    const themeBtn = $('themeToggleBtn');
    const applyTheme = (mode) => {
      document.documentElement.setAttribute('data-theme', mode);
      if (themeBtn) themeBtn.textContent = mode === 'light' ? 'Dark' : 'Light';
      try { localStorage.setItem('aether_theme', mode); } catch (_) {}
    };
    let savedTheme = 'dark';
    try { savedTheme = localStorage.getItem('aether_theme') || 'dark'; } catch (_) {}
    applyTheme(savedTheme === 'light' ? 'light' : 'dark');
    if (themeBtn) {
      themeBtn.addEventListener('click', () => {
        const cur = document.documentElement.getAttribute('data-theme');
        applyTheme(cur === 'light' ? 'dark' : 'light');
      });
    }

    // Accordions
    document.querySelectorAll('[data-accordion]').forEach((card) => {
      card.addEventListener('click', () => card.classList.toggle('expanded'));
    });

    // Presets
    document.querySelectorAll('.preset-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        $('scanText').value = btn.dataset.sample || '';
      });
    });

    // Image picker + drag/drop
    $('pickImageBtn').addEventListener('click', () => $('scanImage').click());
    $('clearImageBtn').addEventListener('click', clearImage);
    $('scanImage').addEventListener('change', (e) => setFile(e.target.files[0]));
    const dz = $('dropzone');
    dz.addEventListener('dragover', (e) => { e.preventDefault(); dz.classList.add('is-drag'); });
    dz.addEventListener('dragleave', () => dz.classList.remove('is-drag'));
    dz.addEventListener('drop', (e) => {
      e.preventDefault();
      dz.classList.remove('is-drag');
      if (e.dataTransfer.files[0]) setFile(e.dataTransfer.files[0]);
    });

    // Submit Scan
    $('scanForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const text = $('scanText').value.trim();
      if (!text && !selectedFile) {
        toast('Enter a URL/message or attach a screenshot.');
        return;
      }
      const fd = new FormData();
      fd.append('input', text);
      fd.append('source', 'web');
      if (selectedFile) fd.append('image', selectedFile);

      const btn = $('runScanBtn');
      btn.disabled = true;
      btn.textContent = 'Analyzing…';
      try {
        const res = await fetch(`${API_BASE}/scan.php`, { method: 'POST', body: fd });
        const data = await res.json();
        if (data.quota && $('quotaPill')) {
          $('quotaPill').textContent = data.quota.is_authenticated
            ? 'Unlimited Member Access'
            : `Quick Access: ${data.quota.remaining} / ${data.quota.limit} free scans left`;
        }
        if (res.status === 403 && data.require_registration) {
          $('registerGateBox').classList.remove('hidden');
          toast('5 free quick scans used — register to continue.');
          return;
        }
        if (!res.ok || !data.ok) {
          toast(data.error || 'Analysis failed.');
          return;
        }
        $('registerGateBox').classList.add('hidden');
        renderScanResult(data.scan);
        toast(`Rated ${data.scan.score}/100 (${data.scan.verdict})`);
        loadAlerts();
      } catch (_) {
        toast('Backend API unreachable. Confirm Apache is running.');
      } finally {
        btn.disabled = false;
        btn.textContent = 'Analyze Threat';
      }
    });

    $('resetScanBtn').addEventListener('click', () => {
      $('scanText').value = '';
      clearImage();
      $('postActionBar').classList.add('hidden');
      $('dispatchBox').classList.add('hidden');
      $('resSignals').replaceChildren();
      $('resScore').textContent = '—';
      $('resVerdict').textContent = 'READY';
      $('resVerdict').className = 'verdict-pill';
      $('resMeta').textContent = 'Submit a URL, message, or screenshot to generate telemetry.';
      $('resActionText').textContent = '';
    });

    // Block Domain
    $('blockDomainBtn').addEventListener('click', async () => {
      if (!lastScan || !lastScan.domain) return;
      try {
        const res = await fetch(`${API_BASE}/block.php`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            action: 'block',
            domain: lastScan.domain,
            category: 'phishing',
            reason: `Blocked from scan ${lastScan.public_id}`,
            public_id: lastScan.public_id,
          }),
        });
        const data = await res.json();
        toast(data.ok ? `Blocked ${data.domain} in extension feed.` : (data.error || 'Block failed.'));
      } catch (_) {
        toast('Unable to reach blocklist API.');
      }
    });

    // Report to Authorities (Draft Packet)
    $('reportAuthBtn').addEventListener('click', async () => {
      if (!lastScan) return;
      try {
        const res = await fetch(`${API_BASE}/report_authority.php`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            public_id: lastScan.public_id,
            domain: lastScan.domain,
            ioc_hash: lastScan.ioc_hash,
            score: lastScan.score,
            verdict: lastScan.verdict,
            summary: lastScan.redacted_preview,
          }),
        });
        const data = await res.json();
        if (!res.ok || !data.ok) {
          toast(data.error || 'Could not generate report.');
          return;
        }
        lastPacket = data;
        $('dispatchBox').textContent = data.text_dispatch;
        $('dispatchBox').classList.remove('hidden');
        $('downloadJsonBtn').classList.remove('hidden');
        $('downloadTxtBtn').classList.remove('hidden');
        loadMatchedAuthorities(lastScan.country_code || 'IN', data.packet);
        toast(`Encrypted draft ${data.packet.report_code} created.`);
      } catch (_) {
        toast('Unable to reach report API.');
      }
    });

    $('downloadJsonBtn').addEventListener('click', () => {
      if (!lastPacket) return;
      downloadFile(`${lastPacket.packet.report_code}.json`, JSON.stringify(lastPacket.packet, null, 2), 'application/json');
    });
    $('downloadTxtBtn').addEventListener('click', () => {
      if (!lastPacket) return;
      downloadFile(`${lastPacket.packet.report_code}.txt`, lastPacket.text_dispatch, 'text/plain');
    });

    // Simulator controls
    document.querySelectorAll('.sim-tab').forEach((btn) => {
      btn.addEventListener('click', () => {
        simIdx = Number(btn.dataset.idx);
        document.querySelectorAll('.sim-tab').forEach((b) => b.classList.toggle('btn-glow', b === btn));
        renderSimulator();
      });
    });
    $('simModeAi').addEventListener('click', () => {
      simMode = 'ai';
      $('simModeAi').classList.add('btn-glow');
      $('simModeHuman').classList.remove('btn-glow');
      renderSimulator();
    });
    $('simModeHuman').addEventListener('click', () => {
      simMode = 'human';
      $('simModeHuman').classList.add('btn-glow');
      $('simModeAi').classList.remove('btn-glow');
      renderSimulator();
    });

    // Defense progress bars on scroll
    const grid = $('defenseGrid');
    if (grid && 'IntersectionObserver' in window) {
      const obs = new IntersectionObserver((entries) => {
        entries.forEach((en) => {
          if (en.isIntersecting) {
            en.target.querySelectorAll('.progress-fill').forEach((bar) => {
              bar.style.width = bar.dataset.target || '0%';
            });
            obs.unobserve(en.target);
          }
        });
      }, { threshold: 0.25 });
      obs.observe(grid);
    }

    // Community Attack Alerts drawer
    const bell = $('alertBellBtn');
    const drawer = $('alertDrawer');
    if (bell && drawer) {
      bell.addEventListener('click', () => {
        drawer.classList.toggle('hidden');
        if (!drawer.classList.contains('hidden')) loadAlerts();
      });
    }
    const closeDrawer = $('closeAlertDrawer');
    if (closeDrawer && drawer) {
      closeDrawer.addEventListener('click', () => drawer.classList.add('hidden'));
    }
    loadAlerts();
  });

  async function loadAlerts() {
    const badge = $('alertCountBadge');
    const list = $('alertDrawerList');
    if (!badge || !list) return;
    try {
      const res = await fetch(`${API_BASE}/notifications.php`);
      const data = await res.json();
      if (!data.ok) return;
      badge.textContent = String(data.unread || 0);
      list.replaceChildren();
      const items = data.items || [];
      if (items.length === 0) {
        const empty = document.createElement('div');
        empty.style.fontSize = '0.76rem';
        empty.style.color = '#94a3b8';
        empty.textContent = 'No recent high-risk alerts yet.';
        list.appendChild(empty);
        return;
      }
      items.slice(0, 10).forEach((item) => {
        const card = document.createElement('div');
        card.className = 'clue-chip';
        card.style.marginBottom = '0';
        const top = document.createElement('div');
        top.style.display = 'flex';
        top.style.justifyContent = 'space-between';
        const title = document.createElement('strong');
        title.style.color = item.severity === 'CRITICAL' ? '#f43f5e' : '#f59e0b';
        title.textContent = item.title;
        const sc = document.createElement('span');
        sc.className = 'mono';
        sc.style.fontSize = '0.68rem';
        sc.textContent = `${item.score}/100`;
        top.append(title, sc);

        const sum = document.createElement('div');
        sum.style.fontSize = '0.72rem';
        sum.style.color = '#cbd5e1';
        sum.style.marginTop = '3px';
        sum.textContent = item.summary;

        const ts = document.createElement('div');
        ts.className = 'mono';
        ts.style.fontSize = '0.65rem';
        ts.style.color = '#64748b';
        ts.style.marginTop = '4px';
        ts.textContent = `${item.country_code} · ${item.attack_type} · ${item.created_at}`;

        card.append(top, sum, ts);
        list.appendChild(card);
      });
    } catch (_) {}
  }

  async function loadMatchedAuthorities(countryCode, packet) {
    const box = $('authoritiesBox');
    if (!box) return;
    try {
      const res = await fetch(`${API_BASE}/authorities.php?country=${encodeURIComponent(countryCode)}`);
      const data = await res.json();
      if (!data.ok || !Array.isArray(data.matched)) return;

      box.replaceChildren();
      const head = document.createElement('div');
      head.className = 'mono';
      head.style.color = '#00f0ff';
      head.style.marginBottom = '8px';
      head.textContent = `RELEVANT AUTHORITIES (${data.country}) — MANUAL DISPATCH CONTACTS`;
      box.appendChild(head);

      data.matched.forEach((a) => {
        const row = document.createElement('div');
        row.style.padding = '7px 0';
        row.style.borderTop = '1px solid rgba(255,255,255,0.08)';
        const name = document.createElement('strong');
        name.style.color = '#fff';
        name.textContent = a.agency_name + (a.helpline ? ` · Helpline: ${a.helpline}` : '');
        const links = document.createElement('div');
        links.style.marginTop = '4px';
        links.style.display = 'flex';
        links.style.gap = '10px';
        links.style.flexWrap = 'wrap';

        if (a.portal_url) {
          const portal = document.createElement('a');
          portal.href = a.portal_url;
          portal.target = '_blank';
          portal.rel = 'noopener noreferrer';
          portal.style.color = '#00f0ff';
          portal.textContent = 'Open Portal ↗';
          links.appendChild(portal);
        }
        if (a.contact_email) {
          const mail = document.createElement('a');
          const subj = encodeURIComponent(`Phishing Report ${packet.report_code} (${packet.indicator_domain})`);
          const body = encodeURIComponent(`Report Code: ${packet.report_code}\nIOC SHA-256: ${packet.ioc_sha256}\nRisk Score: ${packet.risk_score}/100 (${packet.verdict})\nSummary: ${packet.summary_redacted}`);
          mail.href = `mailto:${a.contact_email}?subject=${subj}&body=${body}`;
          mail.style.color = '#c4b5fd';
          mail.textContent = `Draft Email (${a.contact_email})`;
          links.appendChild(mail);
        }
        row.append(name, links);
        box.appendChild(row);
      });
      box.classList.remove('hidden');
    } catch (_) {}
  }
})();
