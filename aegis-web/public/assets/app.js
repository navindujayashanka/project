/**
 * AegisAI Suite — Frontend Workbench Controller
 * Brand: Swift Studios | Event: CONNEXION '26 Stage 01
 * Security: All DOM rendering uses textContent / createElement (no raw HTML injection).
 * Privacy: Password track computes metadata + SHA-256 locally in-browser (zero-knowledge).
 */

(() => {
  'use strict';

  const API_BASE = '../api';
  const RING_CIRCUMFERENCE = 226.19;

  const TRACK_CONFIG = {
    phishing: {
      label: 'URL or Message Content',
      placeholder: 'Paste a suspicious URL, email snippet, or SMS message to inspect…',
      presets: [
        { name: 'Spoofed OTP URL', value: 'http://secure-verify-otp.xyz/login?urgent=1&otp=confirm' },
        { name: 'IDN Lookalike', value: 'https://xn--pple-43d.com/account/password-reset' },
        { name: 'Trusted Domain', value: 'https://github.com/security' },
      ],
    },
    bullying: {
      label: 'Draft Message or Comment',
      placeholder: 'Paste a message to check for harassment, exclusion, or threat cues…',
      presets: [
        { name: 'Exclusion Cue', value: 'Nobody wants you in this group chat, stop showing up!!' },
        { name: 'Neutral Feedback', value: 'I think we should adjust the slide layout before Friday.' },
      ],
    },
    identity: {
      label: 'Snippet to Inspect for PII / Secrets',
      placeholder: 'Paste text, logs, or snippets to check for exposed PII/tokens (auto-redacted before storage)…',
      presets: [
        {
          name: 'Sample Leak + Travel',
          value: 'Contact demo@example.com or +91 9876543210; key sk-demo1234567890abcdef123456',
          session: { prev_country: 'IN', curr_country: 'DE', hours_elapsed: 1.2, new_device: true, unusual_hour: true, vpn_or_tor: false },
        },
        { name: 'Clean Log', value: 'Service heartbeat OK at 14:22 UTC on node-03.' },
      ],
    },
    misinfo: {
      label: 'Headline or Forwarded Post',
      placeholder: 'Paste a viral claim or forwarded message to inspect rumor & attribution cues…',
      presets: [
        { name: 'Chain Forward', value: 'FORWARD IMMEDIATELY to 10 groups!! Banks will freeze ATMs tonight before they delete this!' },
        { name: 'Cited Note', value: 'Official bulletin updated March 2026: https://example.org/press-release' },
      ],
    },
    password: {
      label: 'Password (Evaluated Locally Only)',
      placeholder: 'Type a password to evaluate locally…',
      presets: [
        { name: 'Weak Sample', value: 'qwerty123' },
        { name: 'Strong Passphrase', value: 'River!Mesa#84Cedar&Volt' },
      ],
    },
  };

  const state = {
    track: 'phishing',
    audioEnabled: false,
    editingIncident: null,
    audioCtx: null,
    searchTimer: null,
  };

  const $ = (id) => document.getElementById(id);

  function playTone(freq = 520, duration = 0.05) {
    if (!state.audioEnabled) return;
    try {
      const Ctx = window.AudioContext || window.webkitAudioContext;
      if (!Ctx) return;
      if (!state.audioCtx) state.audioCtx = new Ctx();
      const osc = state.audioCtx.createOscillator();
      const gain = state.audioCtx.createGain();
      osc.type = 'sine';
      osc.frequency.value = freq;
      gain.gain.value = 0.03;
      osc.connect(gain);
      gain.connect(state.audioCtx.destination);
      osc.start();
      osc.stop(state.audioCtx.currentTime + duration);
    } catch (_) {
      // Ignore audio errors silently
    }
  }

  let toastTimer = null;
  function showToast(msg) {
    const el = $('toast');
    el.textContent = msg;
    el.classList.remove('hidden');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add('hidden'), 2800);
  }

  function setApiStatus(online, label) {
    const pill = $('apiStatusPill');
    pill.classList.remove('is-online', 'is-offline');
    pill.classList.add(online ? 'is-online' : 'is-offline');
    $('apiStatusText').textContent = label;
  }

  function applyTheme(theme) {
    document.documentElement.setAttribute('data-theme', theme);
    $('themeToggle').textContent = theme === 'dark' ? 'Light Mode' : 'Dark Mode';
    try {
      localStorage.setItem('aegis_theme', theme);
    } catch (_) {}
  }

  function initTheme() {
    let saved = 'dark';
    try {
      saved = localStorage.getItem('aegis_theme') || 'dark';
    } catch (_) {}
    applyTheme(saved === 'light' ? 'light' : 'dark');
  }

  function switchTrack(track) {
    state.track = track;
    document.querySelectorAll('.track-tab').forEach((btn) => {
      const active = btn.dataset.track === track;
      btn.classList.toggle('is-active', active);
      btn.setAttribute('aria-selected', String(active));
    });

    const cfg = TRACK_CONFIG[track];
    $('scanInputLabel').textContent = cfg.label;
    $('scanInput').placeholder = cfg.placeholder;
    $('textInputWrap').classList.toggle('hidden', track === 'password');
    $('passwordInputWrap').classList.toggle('hidden', track !== 'password');
    $('identitySessionWrap').classList.toggle('hidden', track !== 'identity');
    $('activeModeChip').textContent = track === 'password' ? 'zero-knowledge-client' : 'deterministic-php';

    const presetWrap = $('presetButtons');
    presetWrap.replaceChildren();
    cfg.presets.forEach((p) => {
      const chip = document.createElement('button');
      chip.type = 'button';
      chip.className = 'preset-chip';
      chip.textContent = p.name;
      chip.addEventListener('click', () => {
        if (track === 'password') {
          $('passwordInput').value = p.value;
        } else {
          $('scanInput').value = p.value;
        }
        if (track === 'identity' && p.session) {
          $('prevCountry').value = p.session.prev_country || '';
          $('currCountry').value = p.session.curr_country || '';
          $('hoursElapsed').value = p.session.hours_elapsed ?? '';
          $('newDevice').checked = Boolean(p.session.new_device);
          $('unusualHour').checked = Boolean(p.session.unusual_hour);
          $('vpnOrTor').checked = Boolean(p.session.vpn_or_tor);
        }
        playTone(460, 0.04);
      });
      presetWrap.appendChild(chip);
    });
  }

  async function sha256Hex(str) {
    if (window.crypto && window.crypto.subtle) {
      const data = new TextEncoder().encode(str);
      const buf = await window.crypto.subtle.digest('SHA-256', data);
      return Array.from(new Uint8Array(buf))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
    }
    return '';
  }

  async function computeZeroKnowledgePasswordMeta(raw) {
    const length = raw.length;
    let pool = 0;
    let classes = 0;
    if (/[a-z]/.test(raw)) { pool += 26; classes += 1; }
    if (/[A-Z]/.test(raw)) { pool += 26; classes += 1; }
    if (/\d/.test(raw)) { pool += 10; classes += 1; }
    if (/[^a-zA-Z\d]/.test(raw)) { pool += 33; classes += 1; }
    const entropyBits = length > 0 && pool > 0 ? Number((length * Math.log2(pool)).toFixed(1)) : 0;
    const hasSequence = /(0123|1234|2345|3456|4567|5678|6789|abcd|bcde|qwer|asdf|zxcv)/i.test(raw);
    const hasRepeat = /(.)\1{2,}/.test(raw);
    const commonWords = ['password', '123456', 'qwerty', 'admin', 'welcome', 'letmein', 'iloveyou', 'pass@123', 'india123'];
    const lower = raw.toLowerCase();
    const commonHit = commonWords.some((w) => lower.includes(w));
    const clientHash = await sha256Hex('zk-aegis:' + raw);

    return {
      length,
      classes,
      entropy_bits: entropyBits,
      has_sequence: hasSequence,
      has_repeat: hasRepeat,
      common_hit: commonHit,
      client_hash: clientHash,
    };
  }

  function levelMeta(level) {
    if (level === 'HIGH RISK') return { cls: 'level-high', color: '#ef4444' };
    if (level === 'MODERATE') return { cls: 'level-mod', color: '#f59e0b' };
    return { cls: 'level-low', color: '#22c55e' };
  }

  function renderResult(incident, persisted) {
    const card = $('resultCard');
    card.classList.remove('hidden');

    const score = Number(incident.score || 0);
    const meta = levelMeta(incident.level);
    $('resultScore').textContent = String(score);

    const ring = $('ringProgress');
    ring.style.stroke = meta.color;
    ring.style.strokeDashoffset = String(RING_CIRCUMFERENCE - (RING_CIRCUMFERENCE * score) / 100);

    const levelEl = $('resultLevel');
    levelEl.textContent = incident.level || 'LOW RISK';
    levelEl.className = 'level-badge ' + meta.cls;

    $('resultPublicId').textContent = incident.public_id || 'LOCAL';
    $('resultPersisted').textContent = persisted ? 'saved to ledger' : 'local only';
    $('resultPreview').textContent = incident.input_preview || '';
    $('resultHash').textContent = incident.input_hash ? 'sha256: ' + incident.input_hash : '';

    const redactedBox = $('redactedBox');
    if (incident.track === 'identity' && incident.redacted_text) {
      $('redactedText').textContent = incident.redacted_text;
      redactedBox.classList.remove('hidden');
    } else {
      redactedBox.classList.add('hidden');
    }

    const rephraseBox = $('rephraseBox');
    if (incident.track === 'bullying' && incident.rephrase) {
      $('rephraseText').textContent = incident.rephrase;
      rephraseBox.classList.remove('hidden');
    } else {
      rephraseBox.classList.add('hidden');
    }

    const signalList = $('signalList');
    signalList.replaceChildren();
    (incident.signals || []).forEach((sig) => {
      const li = document.createElement('li');
      li.className = 'signal-item';

      const left = document.createElement('div');
      const title = document.createElement('div');
      title.className = 'signal-title';
      title.textContent = sig.label || sig.code;
      const detail = document.createElement('div');
      detail.className = 'signal-detail';
      detail.textContent = sig.detail || '';
      left.append(title, detail);

      const weight = document.createElement('span');
      weight.className = 'signal-weight';
      const w = Number(sig.weight || 0);
      weight.textContent = w > 0 ? `+${w}` : String(w);
      if (sig.severity === 'high') weight.classList.add('text-danger');
      else if (sig.severity === 'medium') weight.classList.add('text-warn');
      else if (sig.severity === 'safe') weight.classList.add('text-safe');

      li.append(left, weight);
      signalList.appendChild(li);
    });

    const recList = $('recList');
    recList.replaceChildren();
    (incident.recommendations || []).forEach((rec) => {
      const li = document.createElement('li');
      li.textContent = rec;
      recList.appendChild(li);
    });

    playTone(score >= 70 ? 290 : score >= 35 ? 430 : 620, 0.08);
  }

  async function handleScanSubmit(event) {
    event.preventDefault();
    const btn = $('scanBtn');
    const persist = $('persistScan').checked;
    let payload = {
      track: state.track,
      source: 'web',
      persist,
    };

    if (state.track === 'password') {
      const pw = $('passwordInput').value;
      if (!pw) {
        showToast('Enter a password to evaluate locally.');
        return;
      }
      // Strictly send derived metadata only — NEVER the raw password
      payload.meta = await computeZeroKnowledgePasswordMeta(pw);
      payload.input = '';
    } else {
      const text = $('scanInput').value.trim();
      if (!text && state.track !== 'identity') {
        showToast('Paste content or a URL to analyze.');
        return;
      }
      payload.input = text;

      if (state.track === 'identity') {
        payload.session = {
          prev_country: $('prevCountry').value.trim(),
          curr_country: $('currCountry').value.trim(),
          hours_elapsed: $('hoursElapsed').value !== '' ? Number($('hoursElapsed').value) : null,
          new_device: $('newDevice').checked,
          unusual_hour: $('unusualHour').checked,
          vpn_or_tor: $('vpnOrTor').checked,
        };
      }
    }

    btn.disabled = true;
    btn.textContent = 'Analyzing…';

    try {
      const res = await fetch(`${API_BASE}/scan.php`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        showToast(data.error || 'Scan failed.');
        return;
      }
      renderResult(data.incident, Boolean(data.persisted));
      if (data.notice) showToast(data.notice);
      if (data.persisted) loadIncidents();
    } catch (_) {
      setApiStatus(false, 'API Unreachable');
      showToast('Could not reach PHP API. Check XAMPP Apache status.');
    } finally {
      btn.disabled = false;
      btn.textContent = 'Run Analysis';
    }
  }

  function renderTelemetry(kpis) {
    $('kpiTotal').textContent = String(kpis.total ?? 0);
    $('kpiHighRisk').textContent = String(kpis.high_risk ?? 0);
    $('kpiQuarantined').textContent = String(kpis.quarantined ?? 0);
    $('kpiAvgScore').textContent = Number(kpis.avg_score ?? 0).toFixed(1);

    const byTrack = kpis.by_track || {};
    const maxCount = Math.max(1, ...Object.values(byTrack).map((v) => Number(v || 0)));
    const barsWrap = $('telemetryBars');
    barsWrap.replaceChildren();

    ['phishing', 'bullying', 'identity', 'misinfo', 'password'].forEach((t) => {
      const val = Number(byTrack[t] || 0);
      const row = document.createElement('div');
      row.className = 'tbar-row';

      const label = document.createElement('div');
      label.className = 'tbar-label';
      label.textContent = t;

      const track = document.createElement('div');
      track.className = 'tbar-track';
      const fill = document.createElement('div');
      fill.className = 'tbar-fill';
      fill.style.width = `${Math.round((val / maxCount) * 100)}%`;
      track.appendChild(fill);

      const num = document.createElement('div');
      num.className = 'tbar-val tabular';
      num.textContent = String(val);

      row.append(label, track, num);
      barsWrap.appendChild(row);
    });

    const byLevel = kpis.by_level || {};
    const low = Number(byLevel['LOW RISK'] || 0);
    const mod = Number(byLevel['MODERATE'] || 0);
    const high = Number(byLevel['HIGH RISK'] || 0);
    const total = Math.max(1, low + mod + high);

    const sevBar = $('severityBar');
    sevBar.replaceChildren();
    [
      ['sev-low', low],
      ['sev-mod', mod],
      ['sev-high', high],
    ].forEach(([cls, count]) => {
      const seg = document.createElement('div');
      seg.className = 'sev-seg ' + cls;
      seg.style.width = `${(count / total) * 100}%`;
      sevBar.appendChild(seg);
    });

    const legend = $('severityLegend');
    legend.replaceChildren();
    [
      ['Low Risk', low, 'text-safe'],
      ['Moderate', mod, 'text-warn'],
      ['High Risk', high, 'text-danger'],
    ].forEach(([name, count, cls]) => {
      const span = document.createElement('span');
      const strong = document.createElement('strong');
      strong.className = cls + ' tabular';
      strong.textContent = String(count);
      span.append(strong, document.createTextNode(' ' + name));
      legend.appendChild(span);
    });
  }

  function renderIncidents(items) {
    const tbody = $('incidentBody');
    tbody.replaceChildren();

    if (!items || items.length === 0) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 5;
      td.className = 'empty-cell';
      td.textContent = 'No incidents match the current filter.';
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    items.forEach((item) => {
      const tr = document.createElement('tr');

      const tdInc = document.createElement('td');
      const idEl = document.createElement('div');
      idEl.className = 'inc-id';
      idEl.textContent = item.public_id;
      const prevEl = document.createElement('div');
      prevEl.className = 'inc-prev';
      prevEl.textContent = item.input_preview || '—';
      tdInc.append(idEl, prevEl);

      const tdTrack = document.createElement('td');
      tdTrack.textContent = item.track;

      const tdScore = document.createElement('td');
      tdScore.className = 'tabular';
      const meta = levelMeta(item.level);
      const scoreSpan = document.createElement('strong');
      scoreSpan.style.color = meta.color;
      scoreSpan.textContent = String(item.score);
      tdScore.appendChild(scoreSpan);

      const tdStatus = document.createElement('td');
      const chip = document.createElement('span');
      chip.className = 'status-chip';
      chip.textContent = item.status;
      tdStatus.appendChild(chip);

      const tdAction = document.createElement('td');
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'btn btn-ghost btn-sm';
      btn.textContent = 'Triage';
      btn.addEventListener('click', () => openTriageModal(item));
      tdAction.appendChild(btn);

      tr.append(tdInc, tdTrack, tdScore, tdStatus, tdAction);
      tbody.appendChild(tr);
    });
  }

  async function loadIncidents() {
    const params = new URLSearchParams();
    const q = $('filterSearch').value.trim();
    const track = $('filterTrack').value;
    const status = $('filterStatus').value;
    if (q) params.set('q', q);
    if (track) params.set('track', track);
    if (status) params.set('status', status);

    try {
      const res = await fetch(`${API_BASE}/incidents.php?${params.toString()}`);
      const data = await res.json();
      if (!res.ok || !data.ok) {
        setApiStatus(false, 'DB Setup Pending');
        renderTelemetry(data.kpis || {});
        renderIncidents([]);
        return;
      }
      setApiStatus(true, 'Ledger Online');
      renderTelemetry(data.kpis || {});
      renderIncidents(data.items || []);
    } catch (_) {
      setApiStatus(false, 'API Offline');
    }
  }

  function openTriageModal(item) {
    state.editingIncident = item;
    $('modalTitle').textContent = `Triage ${item.public_id}`;
    $('modalMeta').textContent = `${item.track} · score ${item.score} (${item.level})`;
    $('modalPreview').textContent = item.input_preview || '—';
    $('modalStatus').value = item.status;
    $('modalNotes').value = item.notes || '';
    $('triageModal').classList.remove('hidden');
  }

  function closeTriageModal() {
    state.editingIncident = null;
    $('triageModal').classList.add('hidden');
  }

  async function saveTriage() {
    if (!state.editingIncident) return;
    const publicId = state.editingIncident.public_id;
    const status = $('modalStatus').value;
    const notes = $('modalNotes').value.trim();

    try {
      const res = await fetch(`${API_BASE}/status.php`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ public_id: publicId, status, notes }),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        showToast(data.error || 'Failed to update status.');
        return;
      }
      showToast(`Updated ${publicId} → ${status}`);
      playTone(580, 0.05);
      closeTriageModal();
      loadIncidents();
    } catch (_) {
      showToast('Network error updating incident.');
    }
  }

  function renderPolicyList(el, entries) {
    el.replaceChildren();
    if (!entries || entries.length === 0) {
      const li = document.createElement('li');
      li.className = 'policy-item';
      li.textContent = 'No patterns configured.';
      el.appendChild(li);
      return;
    }
    entries.forEach((entry) => {
      const li = document.createElement('li');
      li.className = 'policy-item';

      const info = document.createElement('div');
      const pat = document.createElement('div');
      pat.className = 'mono';
      pat.textContent = entry.pattern;
      const reason = document.createElement('div');
      reason.className = 'policy-reason';
      reason.textContent = entry.reason || '';
      info.append(pat, reason);

      const delBtn = document.createElement('button');
      delBtn.type = 'button';
      delBtn.className = 'btn btn-ghost btn-sm';
      delBtn.textContent = 'Remove';
      delBtn.addEventListener('click', () => deleteListPattern(entry.id));

      li.append(info, delBtn);
      el.appendChild(li);
    });
  }

  async function loadLists() {
    try {
      const res = await fetch(`${API_BASE}/lists.php`);
      const data = await res.json();
      if (!res.ok || !data.ok) return;
      renderPolicyList($('blockList'), data.block || []);
      renderPolicyList($('allowList'), data.allow || []);
    } catch (_) {}
  }

  async function handleListSubmit(event) {
    event.preventDefault();
    const entryType = $('listType').value;
    const pattern = $('listPattern').value.trim();
    const reason = $('listReason').value.trim();
    if (!pattern) return;

    try {
      const res = await fetch(`${API_BASE}/lists.php`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'add', entry_type: entryType, pattern, reason }),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        showToast(data.error || 'Could not add pattern.');
        return;
      }
      $('listPattern').value = '';
      $('listReason').value = '';
      showToast(`Added ${data.pattern} to ${data.entry_type}list`);
      loadLists();
    } catch (_) {
      showToast('Failed to reach policy lists API.');
    }
  }

  async function deleteListPattern(id) {
    try {
      const res = await fetch(`${API_BASE}/lists.php`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'delete', id }),
      });
      const data = await res.json();
      if (data.ok) {
        showToast('Pattern removed.');
        loadLists();
      }
    } catch (_) {}
  }

  function wireEvents() {
    document.querySelectorAll('.track-tab').forEach((btn) => {
      btn.addEventListener('click', () => {
        switchTrack(btn.dataset.track);
        playTone(440, 0.03);
      });
    });

    $('scanForm').addEventListener('submit', handleScanSubmit);
    $('clearBtn').addEventListener('click', () => {
      $('scanInput').value = '';
      $('passwordInput').value = '';
      $('resultCard').classList.add('hidden');
    });

    $('themeToggle').addEventListener('click', () => {
      const current = document.documentElement.getAttribute('data-theme');
      applyTheme(current === 'dark' ? 'light' : 'dark');
    });

    $('audioToggle').addEventListener('click', () => {
      state.audioEnabled = !state.audioEnabled;
      const btn = $('audioToggle');
      btn.setAttribute('aria-pressed', String(state.audioEnabled));
      btn.textContent = state.audioEnabled ? 'Audio: On' : 'Audio: Off';
      if (state.audioEnabled) playTone(520, 0.05);
    });

    $('refreshBtn').addEventListener('click', () => {
      loadIncidents();
      loadLists();
      showToast('Refreshed.');
    });

    $('filterTrack').addEventListener('change', loadIncidents);
    $('filterStatus').addEventListener('change', loadIncidents);
    $('filterSearch').addEventListener('input', () => {
      clearTimeout(state.searchTimer);
      state.searchTimer = setTimeout(loadIncidents, 220);
    });

    $('listForm').addEventListener('submit', handleListSubmit);
    $('modalClose').addEventListener('click', closeTriageModal);
    $('modalCancel').addEventListener('click', closeTriageModal);
    $('modalSave').addEventListener('click', saveTriage);
    $('triageModal').addEventListener('click', (e) => {
      if (e.target === $('triageModal')) closeTriageModal();
    });
  }

  document.addEventListener('DOMContentLoaded', () => {
    initTheme();
    switchTrack('phishing');
    wireEvents();
    loadIncidents();
    loadLists();
  });
})();
