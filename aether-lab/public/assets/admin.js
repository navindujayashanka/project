/**
 * AETHER // Admin World-Map Intelligence Controller
 * Renders equirectangular country centroid markers, similarity clusters,
 * CSRF-protected incident triage, and AES-256-GCM decrypted audit logs.
 */

(() => {
  'use strict';

  const API_BASE = '../api';
  const $ = (id) => document.getElementById(id);
  const csrfMeta = document.querySelector('meta[name="aether-csrf"]');
  const csrfToken = csrfMeta ? csrfMeta.getAttribute('content') : '';

  let toastTimer = null;
  function toast(msg) {
    const el = $('toast');
    if (!el) return;
    el.textContent = msg;
    el.classList.remove('hidden');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add('hidden'), 3000);
  }

  function initAmbient() {
    const canvas = $('aurora-canvas');
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    const w = (canvas.width = window.innerWidth);
    const h = (canvas.height = window.innerHeight);
    const g1 = ctx.createRadialGradient(w * 0.22, h * 0.2, 0, w * 0.22, h * 0.2, w * 0.38);
    g1.addColorStop(0, 'rgba(0, 240, 255, 0.28)');
    g1.addColorStop(1, 'rgba(5, 5, 8, 0)');
    ctx.fillStyle = g1;
    ctx.fillRect(0, 0, w, h);
    const g2 = ctx.createRadialGradient(w * 0.8, h * 0.75, 0, w * 0.8, h * 0.75, w * 0.36);
    g2.addColorStop(0, 'rgba(139, 92, 246, 0.3)');
    g2.addColorStop(1, 'rgba(5, 5, 8, 0)');
    ctx.fillStyle = g2;
    ctx.fillRect(0, 0, w, h);

    // Normal system cursor preserved (no custom reticle or ripple)
  }

  function renderTrendChart(points) {
    const svg = $('trendChartSvg');
    if (!svg) return;
    svg.replaceChildren();
    const NS = 'http://www.w3.org/2000/svg';
    const data = Array.isArray(points) && points.length > 0 ? points : [{ label: '01', score: 0 }];

    const padL = 34;
    const padR = 16;
    const padT = 18;
    const padB = 28;
    const W = 560 - padL - padR;
    const H = 170 - padT - padB;

    const defs = document.createElementNS(NS, 'defs');
    const grad = document.createElementNS(NS, 'linearGradient');
    grad.setAttribute('id', 'aetherAreaGrad');
    grad.setAttribute('x1', '0'); grad.setAttribute('y1', '0');
    grad.setAttribute('x2', '0'); grad.setAttribute('y2', '1');
    const s1 = document.createElementNS(NS, 'stop');
    s1.setAttribute('offset', '0%'); s1.setAttribute('stop-color', '#00f0ff'); s1.setAttribute('stop-opacity', '0.35');
    const s2 = document.createElementNS(NS, 'stop');
    s2.setAttribute('offset', '100%'); s2.setAttribute('stop-color', '#00f0ff'); s2.setAttribute('stop-opacity', '0.02');
    grad.append(s1, s2);
    defs.appendChild(grad);
    svg.appendChild(defs);

    // Gridlines
    [0, 50, 100].forEach((val) => {
      const y = padT + H - (val / 100) * H;
      const line = document.createElementNS(NS, 'line');
      line.setAttribute('x1', String(padL)); line.setAttribute('x2', String(padL + W));
      line.setAttribute('y1', String(y)); line.setAttribute('y2', String(y));
      line.setAttribute('stroke', 'rgba(148,163,184,0.14)');
      line.setAttribute('stroke-dasharray', '3 3');
      svg.appendChild(line);

      const lbl = document.createElementNS(NS, 'text');
      lbl.setAttribute('x', String(padL - 8)); lbl.setAttribute('y', String(y + 4));
      lbl.setAttribute('text-anchor', 'end');
      lbl.setAttribute('fill', '#64748b');
      lbl.setAttribute('font-size', '10');
      lbl.setAttribute('font-family', 'JetBrains Mono, monospace');
      lbl.textContent = String(val);
      svg.appendChild(lbl);
    });

    const coords = data.map((p, i) => {
      const x = data.length === 1 ? padL + W / 2 : padL + (i / (data.length - 1)) * W;
      const y = padT + H - (Math.max(0, Math.min(100, Number(p.score || 0))) / 100) * H;
      return { x, y, ...p };
    });

    const lineD = coords.map((c, i) => `${i === 0 ? 'M' : 'L'}${c.x.toFixed(1)},${c.y.toFixed(1)}`).join(' ');
    const areaD = `${lineD} L${coords[coords.length - 1].x.toFixed(1)},${(padT + H).toFixed(1)} L${coords[0].x.toFixed(1)},${(padT + H).toFixed(1)} Z`;

    const area = document.createElementNS(NS, 'path');
    area.setAttribute('d', areaD);
    area.setAttribute('fill', 'url(#aetherAreaGrad)');
    svg.appendChild(area);

    const path = document.createElementNS(NS, 'path');
    path.setAttribute('d', lineD);
    path.setAttribute('fill', 'none');
    path.setAttribute('stroke', '#00f0ff');
    path.setAttribute('stroke-width', '2.4');
    path.setAttribute('stroke-linejoin', 'round');
    svg.appendChild(path);

    coords.forEach((c, idx) => {
      const dot = document.createElementNS(NS, 'circle');
      dot.setAttribute('cx', String(c.x)); dot.setAttribute('cy', String(c.y));
      const isLast = idx === coords.length - 1;
      dot.setAttribute('r', isLast ? '5' : '3.2');
      dot.setAttribute('fill', c.score >= 70 ? '#f43f5e' : c.score >= 35 ? '#f59e0b' : '#10b981');
      dot.setAttribute('stroke', '#050508'); dot.setAttribute('stroke-width', '1.5');
      svg.appendChild(dot);

      const xLbl = document.createElementNS(NS, 'text');
      xLbl.setAttribute('x', String(c.x)); xLbl.setAttribute('y', String(padT + H + 16));
      xLbl.setAttribute('text-anchor', 'middle');
      xLbl.setAttribute('fill', '#64748b');
      xLbl.setAttribute('font-size', '9');
      xLbl.setAttribute('font-family', 'JetBrains Mono, monospace');
      xLbl.textContent = c.label || String(idx + 1);
      svg.appendChild(xLbl);
    });

    const latest = coords[coords.length - 1];
    const badge = $('trendLatestBadge');
    if (badge && latest) {
      badge.textContent = `LATEST ${latest.score}`;
      badge.className = 'verdict-pill ' + (latest.score >= 70 ? 'verdict-malicious' : latest.score >= 35 ? 'verdict-suspicious' : 'verdict-safe');
    }
  }

  function renderDonutChart(counts) {
    const svg = $('donutChartSvg');
    if (!svg) return;
    svg.replaceChildren();
    const NS = 'http://www.w3.org/2000/svg';
    const safe = Number(counts.SAFE || 0);
    const susp = Number(counts.SUSPICIOUS || 0);
    const mal  = Number(counts.MALICIOUS || 0);
    const total = Math.max(1, safe + susp + mal);

    const cx = 78; const cy = 85; const r = 52;
    const circ = 2 * Math.PI * r;
    let offset = 0;

    [
      [mal, '#f43f5e', 'Malicious'],
      [susp, '#f59e0b', 'Suspicious'],
      [safe, '#10b981', 'Safe'],
    ].forEach(([val, color, label], i) => {
      const frac = val / total;
      const segLen = frac * circ;
      const circle = document.createElementNS(NS, 'circle');
      circle.setAttribute('cx', String(cx)); circle.setAttribute('cy', String(cy));
      circle.setAttribute('r', String(r));
      circle.setAttribute('fill', 'none');
      circle.setAttribute('stroke', color);
      circle.setAttribute('stroke-width', '14');
      circle.setAttribute('stroke-dasharray', `${segLen} ${circ}`);
      circle.setAttribute('stroke-dashoffset', String(-offset));
      circle.setAttribute('transform', `rotate(-90 ${cx} ${cy})`);
      svg.appendChild(circle);
      offset += segLen;

      const leg = document.createElementNS(NS, 'text');
      leg.setAttribute('x', '148'); leg.setAttribute('y', String(66 + i * 24));
      leg.setAttribute('fill', color); leg.setAttribute('font-size', '11');
      leg.setAttribute('font-family', 'JetBrains Mono, monospace');
      leg.textContent = `${val} ${label}`;
      svg.appendChild(leg);
    });

    const center = document.createElementNS(NS, 'text');
    center.setAttribute('x', String(cx)); center.setAttribute('y', String(cy + 6));
    center.setAttribute('text-anchor', 'middle');
    center.setAttribute('fill', '#fff');
    center.setAttribute('font-size', '20');
    center.setAttribute('font-weight', '700');
    center.textContent = String(safe + susp + mal);
    svg.appendChild(center);
  }

  function renderAttackBars(types) {
    const wrap = $('attackBarsWrap');
    if (!wrap) return;
    wrap.replaceChildren();
    const arr = Array.isArray(types) ? types : [];
    const max = Math.max(1, ...arr.map((a) => Number(a.count || 0)));
    if (arr.length === 0) {
      wrap.textContent = 'No attack data yet.';
      return;
    }
    arr.forEach((a) => {
      const row = document.createElement('div');
      row.className = 'bar-row';
      const lbl = document.createElement('span');
      lbl.className = 'mono';
      lbl.style.color = '#cbd5e1';
      lbl.textContent = a.type;
      const track = document.createElement('div');
      track.className = 'bar-track';
      const fill = document.createElement('div');
      fill.className = 'bar-fill';
      fill.style.width = `${Math.round((Number(a.count || 0) / max) * 100)}%`;
      track.appendChild(fill);
      const cnt = document.createElement('span');
      cnt.className = 'mono tabular';
      cnt.style.textAlign = 'right';
      cnt.textContent = String(a.count);
      row.append(lbl, track, cnt);
      wrap.appendChild(row);
    });
  }

  // Calibrated marker positions matching public/assets/world-map.jpg (960x540)
  const MAP_POINTS = {
    US: [215, 224],
    CA: [208, 152],
    BR: [322, 368],
    GB: [458, 178],
    FR: [466, 206],
    DE: [492, 186],
    NL: [478, 182],
    IN: [646, 282],
    SG: [706, 336],
    JP: [792, 222],
    AU: [758, 396],
    UN: [480, 270],
  };

  function project(lat, lon, countryCode) {
    const cc = String(countryCode || '').toUpperCase();
    if (MAP_POINTS[cc]) return MAP_POINTS[cc];
    const x = 75 + ((lon + 180) / 360) * 810;
    const y = 72 + ((90 - lat) / 180) * 410;
    return [x, y];
  }

  function renderWorldMap(points) {
    const markers = $('mapMarkers');
    const arcs = $('mapArcs');
    if (!markers || !arcs) return;
    markers.replaceChildren();
    arcs.replaceChildren();

    const hub = project(22.6, 78.9, 'IN'); // Hub marker
    const NS = 'http://www.w3.org/2000/svg';

    points.forEach((pt) => {
      const [x, y] = project(Number(pt.lat || 0), Number(pt.lon || 0), pt.country);
      const color = pt.malicious > 0 ? '#f43f5e' : '#00f0ff';
      const r = Math.min(18, 6 + Number(pt.total || 1) * 2.5);

      if (pt.country !== 'IN') {
        const path = document.createElementNS(NS, 'path');
        const mx = (x + hub[0]) / 2;
        const my = Math.min(y, hub[1]) - 36;
        path.setAttribute('d', `M${x},${y} Q${mx},${my} ${hub[0]},${hub[1]}`);
        path.setAttribute('fill', 'none');
        path.setAttribute('stroke', 'rgba(0,240,255,0.22)');
        path.setAttribute('stroke-width', '1.2');
        path.setAttribute('stroke-dasharray', '4 4');
        arcs.appendChild(path);
      }

      const ring = document.createElementNS(NS, 'circle');
      ring.setAttribute('cx', String(x));
      ring.setAttribute('cy', String(y));
      ring.setAttribute('r', String(r + 2));
      ring.setAttribute('fill', color);
      ring.setAttribute('class', 'map-pulse');
      markers.appendChild(ring);

      const dot = document.createElementNS(NS, 'circle');
      dot.setAttribute('cx', String(x));
      dot.setAttribute('cy', String(y));
      dot.setAttribute('r', '6');
      dot.setAttribute('fill', color);
      dot.setAttribute('stroke', '#050508');
      dot.setAttribute('stroke-width', '1.8');
      dot.style.cursor = 'pointer';
      dot.addEventListener('mouseenter', () => {
        const info = $('mapHoverInfo');
        if (info) info.textContent = `${pt.name} (${pt.country}): ${pt.total} scans · ${pt.malicious} malicious · ${pt.blocked} blocked`;
        renderCountryBreakout(pt);
      });
      dot.addEventListener('click', () => {
        renderCountryBreakout(pt);
      });
      markers.appendChild(dot);

      const lbl = document.createElementNS(NS, 'text');
      lbl.setAttribute('x', String(x));
      lbl.setAttribute('y', String(y - 10));
      lbl.setAttribute('text-anchor', 'middle');
      lbl.setAttribute('fill', '#e2e8f0');
      lbl.setAttribute('font-size', '9.5');
      lbl.setAttribute('font-family', 'JetBrains Mono, monospace');
      lbl.textContent = pt.country;
      markers.appendChild(lbl);
    });
  }

  async function renderCountryBreakout(pt) {
    const panel = $('countryBreakout');
    if (!panel) return;
    panel.replaceChildren();

    const head = document.createElement('div');
    head.style.display = 'flex';
    head.style.justifyContent = 'space-between';
    head.style.flexWrap = 'wrap';
    head.style.gap = '8px';
    head.style.marginBottom = '8px';

    const title = document.createElement('strong');
    title.style.color = '#00f0ff';
    title.className = 'mono';
    title.textContent = `${pt.name} (${pt.country}) — ${pt.total} scans · ${pt.malicious} malicious · ${pt.blocked} blocked`;

    const meta = document.createElement('span');
    meta.className = 'mono';
    meta.style.color = '#94a3b8';
    meta.textContent = `Latest: ${pt.latest_attack_at || 'N/A'} · Top Cluster: ${pt.top_cluster || '—'} · Peak: ${pt.peak_score || 0}/100`;
    head.append(title, meta);
    panel.appendChild(head);

    if (Array.isArray(pt.recent_incidents) && pt.recent_incidents.length > 0) {
      const ul = document.createElement('ul');
      ul.style.margin = '0 0 8px';
      ul.style.paddingLeft = '16px';
      ul.style.color = '#cbd5e1';
      pt.recent_incidents.forEach((inc) => {
        const li = document.createElement('li');
        li.textContent = `[${inc.score}/100 ${inc.verdict}] ${inc.domain} — ${inc.status} (${inc.created_at})`;
        if (inc.preview_url) {
          const link = document.createElement('a');
          link.href = inc.preview_url;
          link.target = '_blank';
          link.rel = 'noopener noreferrer';
          link.style.color = '#00f0ff';
          link.style.marginLeft = '8px';
          link.textContent = '[View Screenshot]';
          li.appendChild(link);
        }
        ul.appendChild(li);
      });
      panel.appendChild(ul);
    }

    try {
      const res = await fetch(`${API_BASE}/authorities.php?country=${encodeURIComponent(pt.country)}`);
      const data = await res.json();
      if (data.ok && Array.isArray(data.matched) && data.matched[0]) {
        const auth = data.matched[0];
        const aDiv = document.createElement('div');
        aDiv.className = 'mono';
        aDiv.style.fontSize = '0.7rem';
        aDiv.style.color = '#c4b5fd';
        aDiv.textContent = `Regional Authority: ${auth.agency_name}${auth.helpline ? ' · Helpline: ' + auth.helpline : ''}${auth.contact_email ? ' · ' + auth.contact_email : ''}`;
        panel.appendChild(aDiv);
      }
    } catch (_) {}
  }

  function renderClusters(clusters) {
    const wrap = $('clusterList');
    if (!wrap) return;
    wrap.replaceChildren();
    if (!clusters || clusters.length === 0) {
      wrap.textContent = 'No similarity clusters recorded yet.';
      return;
    }
    clusters.forEach((c) => {
      const card = document.createElement('div');
      card.className = 'clue-chip';
      card.style.marginBottom = '0';
      const head = document.createElement('div');
      head.style.display = 'flex';
      head.style.justifyContent = 'space-between';
      const key = document.createElement('strong');
      key.className = 'mono';
      key.style.color = '#00f0ff';
      key.textContent = c.similarity_key;
      const cnt = document.createElement('span');
      cnt.className = 'mono tabular';
      cnt.style.color = '#c4b5fd';
      cnt.textContent = `${c.count} hits · peak ${c.peak_score}`;
      head.append(key, cnt);

      const dom = document.createElement('div');
      dom.style.fontSize = '0.72rem';
      dom.style.color = '#94a3b8';
      dom.style.marginTop = '4px';
      dom.textContent = c.domains || 'no domain';
      card.append(head, dom);
      wrap.appendChild(card);
    });
  }

  function renderIncidents(items) {
    const tbody = $('admIncidentBody');
    if (!tbody) return;
    tbody.replaceChildren();
    if (!items || items.length === 0) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 8;
      td.textContent = 'No incidents match this filter.';
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    items.forEach((item) => {
      const tr = document.createElement('tr');

      const tdId = document.createElement('td');
      tdId.className = 'mono';
      tdId.textContent = item.public_id;

      const tdDom = document.createElement('td');
      tdDom.style.maxWidth = '240px';
      tdDom.style.overflow = 'hidden';
      tdDom.style.textOverflow = 'ellipsis';
      tdDom.style.whiteSpace = 'nowrap';
      tdDom.textContent = item.domain || item.redacted_preview || '—';

      const tdClu = document.createElement('td');
      tdClu.className = 'mono';
      tdClu.textContent = item.similarity_key;

      const tdCC = document.createElement('td');
      tdCC.className = 'mono';
      tdCC.textContent = item.country_code;

      const tdScore = document.createElement('td');
      tdScore.className = 'tabular mono';
      tdScore.style.color = item.verdict === 'MALICIOUS' ? '#f43f5e' : item.verdict === 'SUSPICIOUS' ? '#f59e0b' : '#10b981';
      tdScore.textContent = String(item.score);

      const tdProv = document.createElement('td');
      tdProv.className = 'mono';
      tdProv.textContent = item.provider_used;

      const tdSel = document.createElement('td');
      const sel = document.createElement('select');
      sel.className = 'aether-input';
      sel.style.padding = '4px 6px';
      sel.style.fontSize = '0.72rem';
      ['open', 'blocked', 'reported', 'false_positive', 'resolved'].forEach((st) => {
        const opt = document.createElement('option');
        opt.value = st;
        opt.textContent = st;
        if (st === item.status) opt.selected = true;
        sel.appendChild(opt);
      });
      tdSel.appendChild(sel);

      const tdBtn = document.createElement('td');
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'btn btn-sm';
      btn.textContent = 'Save';
      btn.addEventListener('click', () => updateStatus(item.public_id, sel.value));
      tdBtn.appendChild(btn);

      tr.append(tdId, tdDom, tdClu, tdCC, tdScore, tdProv, tdSel, tdBtn);
      tbody.appendChild(tr);
    });
  }

  function renderAudit(logs) {
    const tbody = $('admAuditBody');
    if (!tbody) return;
    tbody.replaceChildren();
    (logs || []).forEach((log) => {
      const tr = document.createElement('tr');
      [
        log.created_at,
        log.actor,
        log.action,
        log.target_ref || '—',
        log.detail || '—',
        String(log.entry_hash || '').slice(0, 14) + '…',
      ].forEach((val) => {
        const td = document.createElement('td');
        td.className = 'mono';
        td.style.fontSize = '0.7rem';
        td.textContent = String(val);
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    });
  }

  async function updateStatus(publicId, status) {
    try {
      const res = await fetch(`${API_BASE}/incident_status.php`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-CSRF-Token': csrfToken,
        },
        body: JSON.stringify({ public_id: publicId, status }),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        toast(data.error || 'Update failed.');
        return;
      }
      toast(`${publicId} -> ${status}`);
      loadTelemetry();
    } catch (_) {
      toast('Network error saving status.');
    }
  }

  async function loadTelemetry() {
    const hasMap = Boolean($('worldMapSvg'));
    const hasAdmin = Boolean($('admTotal'));
    if (!hasMap && !hasAdmin) return;
    const st = $('admStatusFilter') ? $('admStatusFilter').value : '';
    const qs = st ? `?status=${encodeURIComponent(st)}` : '';
    try {
      const res = await fetch(`${API_BASE}/telemetry.php${qs}`);
      const data = await res.json();
      if (!res.ok || !data.ok) {
        toast(data.error || 'Failed to load telemetry.');
        return;
      }
      if (hasAdmin) {
        $('admTotal').textContent = String(data.kpis.total_scans ?? 0);
        $('admMalicious').textContent = String(data.kpis.malicious ?? 0);
        $('admBlocked').textContent = String(data.kpis.blocked_domains ?? 0);
        $('admReports').textContent = String(data.kpis.authority_reports ?? 0);
      }
      renderWorldMap(data.map_points || []);
      renderTrendChart(data.score_trend || []);
      renderDonutChart(data.verdict_counts || {});
      renderAttackBars(data.attack_types || []);
      renderClusters(data.clusters || []);
      renderIncidents(data.incidents || []);
      renderAudit(data.audit_logs || []);
    } catch (_) {
      toast('Telemetry API unreachable.');
    }
  }

  document.addEventListener('DOMContentLoaded', () => {
    initAmbient();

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

    if ($('refreshAdminBtn')) $('refreshAdminBtn').addEventListener('click', loadTelemetry);
    if ($('refreshDashBtn')) $('refreshDashBtn').addEventListener('click', loadTelemetry);
    if ($('admStatusFilter')) $('admStatusFilter').addEventListener('change', loadTelemetry);

    // Fixed Left Collapsible Sidebar toggle (persisted)
    const dashLayout = $('dashLayout');
    const collapseBtn = $('sidebarCollapseBtn');
    if (dashLayout && collapseBtn) {
      let collapsed = false;
      try { collapsed = localStorage.getItem('pg_sidebar_collapsed') === '1'; } catch (_) {}
      dashLayout.classList.toggle('is-collapsed', collapsed);
      collapseBtn.addEventListener('click', () => {
        const next = !dashLayout.classList.contains('is-collapsed');
        dashLayout.classList.toggle('is-collapsed', next);
        try { localStorage.setItem('pg_sidebar_collapsed', next ? '1' : '0'); } catch (_) {}
      });
    }

    // 6-Page Sidebar Navigation
    const sideLinks = document.querySelectorAll('.side-link[data-page]');
    sideLinks.forEach((btn) => {
      btn.addEventListener('click', () => {
        const target = btn.getAttribute('data-page');
        sideLinks.forEach((l) => l.classList.toggle('is-active', l === btn));
        document.querySelectorAll('.dash-page').forEach((p) => {
          p.classList.toggle('is-active', p.id === `page-${target}`);
        });
      });
    });

    // In-Dashboard Report Threat Form (supports text + screenshot + optional block)
    const reportForm = $('dashReportForm');
    if (reportForm) {
      reportForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        const input = $('dashReportInput').value.trim();
        const fileEl = $('dashReportImage');
        const file = fileEl && fileEl.files[0] ? fileEl.files[0] : null;
        if (!input && !file) {
          toast('Enter a URL/message or attach a screenshot.');
          return;
        }
        const fd = new FormData();
        fd.append('input', input);
        fd.append('source', 'web');
        if (file) fd.append('image', file);

        try {
          const res = await fetch(`${API_BASE}/scan.php`, { method: 'POST', body: fd });
          const data = await res.json();
          if (!res.ok || !data.ok) {
            toast(data.error || 'Report failed.');
            return;
          }
          const scan = data.scan;
          let msg = `Saved ${scan.public_id} · Score: ${scan.score}/100 (${scan.verdict}) · Provider: ${scan.provider_used}`;
          if ($('dashAlsoBlock').checked && scan.domain) {
            await fetch(`${API_BASE}/block.php`, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ action: 'block', domain: scan.domain, category: 'phishing', reason: `Reported from dashboard (${scan.public_id})`, public_id: scan.public_id }),
            });
            msg += ` · Blocked ${scan.domain} in extension feed!`;
          }
          $('dashReportOut').textContent = msg;
          $('dashReportOut').classList.remove('hidden');
          toast('Report saved & community alerted silently.');
          loadTelemetry();
        } catch (_) {
          toast('Network error submitting report.');
        }
      });
    }

    // Silent real-time refresh every 15 seconds (zero annoying sounds)
    if ($('dashAlertsContainer')) {
      setInterval(async () => {
        try {
          const res = await fetch(`${API_BASE}/notifications.php`);
          const data = await res.json();
          if (!data.ok || !Array.isArray(data.items)) return;
          const wrap = $('dashAlertsContainer');
          wrap.replaceChildren();
          data.items.forEach((al) => {
            const card = document.createElement('div');
            card.className = 'clue-chip';
            card.style.marginBottom = '0';
            const top = document.createElement('div');
            top.style.display = 'flex';
            top.style.justifyContent = 'space-between';
            const title = document.createElement('strong');
            title.style.color = al.severity === 'CRITICAL' ? '#f43f5e' : '#f59e0b';
            title.textContent = al.title;
            const sc = document.createElement('span');
            sc.className = 'mono';
            sc.textContent = `${al.score}/100`;
            top.append(title, sc);
            const sum = document.createElement('div');
            sum.style.fontSize = '0.76rem';
            sum.style.color = '#cbd5e1';
            sum.style.marginTop = '4px';
            sum.textContent = al.summary;
            const meta = document.createElement('div');
            meta.className = 'mono';
            meta.style.fontSize = '0.68rem';
            meta.style.color = '#64748b';
            meta.style.marginTop = '4px';
            meta.textContent = `${al.country_code} · ${al.attack_type} · ${al.created_at}`;
            card.append(top, sum, meta);
            wrap.appendChild(card);
          });
        } catch (_) {}
      }, 15000);
    }

    loadTelemetry();
  });
})();
