<?php
/**
 * AegisAI Suite — Main 5-Track Workbench & Triage Console
 * Brand: Swift Studios | Event: CONNEXION '26 Stage 01
 */
declare(strict_types=1);
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: strict-origin-when-cross-origin');
header('X-Frame-Options: DENY');
?><!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>AegisAI Suite — CONNEXION '26 Stage 01 | Swift Studios</title>
  <link rel="stylesheet" href="assets/app.css" />
</head>
<body>
  <div class="ambient-bg" aria-hidden="true">
    <div class="orb orb-1"></div>
    <div class="orb orb-2"></div>
    <div class="orb orb-3"></div>
  </div>

  <div class="app-shell">
    <!-- Top Navigation Bar -->
    <header class="topbar glass">
      <div class="brand">
        <div class="brand-mark" aria-hidden="true">
          <svg viewBox="0 0 28 28" fill="none" xmlns="http://www.w3.org/2000/svg">
            <path d="M14 2.5L24 6.8V13.6C24 19.3 19.7 23.9 14 25.5C8.3 23.9 4 19.3 4 13.6V6.8L14 2.5Z" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/>
            <path d="M10.2 14.1L12.8 16.7L18.1 11.4" stroke="#38bdf8" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
          </svg>
        </div>
        <div>
          <div class="brand-title">AegisAI Suite <span class="badge-poc">POC Simulation</span></div>
          <div class="brand-sub">CONNEXION '26 · Stage 01 · Swift Studios</div>
        </div>
      </div>

      <div class="topbar-actions">
        <span class="status-pill" id="apiStatusPill" title="Backend ledger connection status">
          <span class="dot"></span>
          <span id="apiStatusText">Connecting…</span>
        </span>
        <a class="btn btn-ghost btn-sm" href="../api/export.php?format=csv" download>Export CSV</a>
        <a class="btn btn-ghost btn-sm" href="../api/export.php?format=json" download>JSON</a>
        <button class="btn btn-ghost btn-sm" id="audioToggle" type="button" aria-pressed="false" title="Toggle subtle UI audio cues">Audio: Off</button>
        <button class="btn btn-ghost btn-sm" id="themeToggle" type="button" aria-label="Switch color theme">Light Mode</button>
      </div>
    </header>

    <!-- Honest POC Disclosure Strip -->
    <div class="disclosure-strip glass-subtle">
      <strong>POC Notice:</strong> Scoring uses deterministic PHP/JS heuristics and sample baseline data—not a production ML feed.
      Password checks run zero-knowledge in your browser (raw secrets are never stored). Optional external LLM enrichment hook is disabled by default.
    </div>

    <!-- KPI Strip -->
    <section class="kpi-grid" aria-label="Incident summary metrics">
      <div class="kpi-card glass">
        <div class="kpi-label">Total Scans</div>
        <div class="kpi-value tabular" id="kpiTotal">—</div>
        <div class="kpi-foot">All 5 tracks combined</div>
      </div>
      <div class="kpi-card glass">
        <div class="kpi-label">High Risk</div>
        <div class="kpi-value tabular text-danger" id="kpiHighRisk">—</div>
        <div class="kpi-foot">Score ≥ 70</div>
      </div>
      <div class="kpi-card glass">
        <div class="kpi-label">Quarantined</div>
        <div class="kpi-value tabular text-warn" id="kpiQuarantined">—</div>
        <div class="kpi-foot">Awaiting analyst review</div>
      </div>
      <div class="kpi-card glass">
        <div class="kpi-label">Avg Risk Score</div>
        <div class="kpi-value tabular text-accent" id="kpiAvgScore">—</div>
        <div class="kpi-foot">0 (safe) – 100 (critical)</div>
      </div>
    </section>

    <!-- Split-Screen Main Workbench -->
    <main class="workbench-grid">
      <!-- LEFT: 5-Track Scanner -->
      <section class="panel glass" aria-label="Multi-track security scanner">
        <div class="panel-header">
          <div>
            <h1 class="panel-title">Detection Workbench</h1>
            <p class="panel-desc">Choose a protection track, test a sample, and inspect explainable risk signals.</p>
          </div>
          <span class="chip-mono" id="activeModeChip">deterministic-php</span>
        </div>

        <nav class="track-tabs" role="tablist" aria-label="Protection tracks">
          <button class="track-tab is-active" type="button" role="tab" aria-selected="true" data-track="phishing">Phishing</button>
          <button class="track-tab" type="button" role="tab" aria-selected="false" data-track="bullying">Cyberbullying</button>
          <button class="track-tab" type="button" role="tab" aria-selected="false" data-track="identity">Identity &amp; PII</button>
          <button class="track-tab" type="button" role="tab" aria-selected="false" data-track="misinfo">Misinformation</button>
          <button class="track-tab" type="button" role="tab" aria-selected="false" data-track="password">Password ZK</button>
        </nav>

        <form id="scanForm" class="scan-form" autocomplete="off">
          <div class="field-row-top">
            <label for="scanInput" id="scanInputLabel" class="field-label">URL or Message Content</label>
            <div class="preset-group" id="presetButtons"></div>
          </div>

          <div id="textInputWrap">
            <textarea id="scanInput" class="glass-input" rows="4" maxlength="12000"
              placeholder="Paste a suspicious URL, email snippet, or SMS message to inspect…"></textarea>
          </div>

          <div id="passwordInputWrap" class="hidden">
            <input id="passwordInput" type="password" class="glass-input" autocomplete="new-password"
              placeholder="Type a password to evaluate locally in your browser…" />
            <div class="zk-note">
              Zero-knowledge mode: evaluated locally via Web Crypto SHA-256. Only length, character classes, entropy estimate, and hash metadata are sent to the server.
            </div>
          </div>

          <!-- Optional Identity Session Anomaly Fields -->
          <div id="identitySessionWrap" class="session-grid hidden">
            <div class="session-field">
              <label for="prevCountry">Prev Country</label>
              <input id="prevCountry" class="glass-input input-sm" maxlength="2" placeholder="IN" />
            </div>
            <div class="session-field">
              <label for="currCountry">Curr Country</label>
              <input id="currCountry" class="glass-input input-sm" maxlength="2" placeholder="DE" />
            </div>
            <div class="session-field">
              <label for="hoursElapsed">Hours Elapsed</label>
              <input id="hoursElapsed" type="number" step="0.1" min="0" class="glass-input input-sm" placeholder="1.2" />
            </div>
            <label class="toggle-chip"><input id="newDevice" type="checkbox" /> New device</label>
            <label class="toggle-chip"><input id="unusualHour" type="checkbox" /> Off-hours</label>
            <label class="toggle-chip"><input id="vpnOrTor" type="checkbox" /> VPN / Tor</label>
          </div>

          <div class="form-actions">
            <label class="toggle-chip">
              <input id="persistScan" type="checkbox" checked />
              Log to incident ledger
            </label>
            <div class="action-buttons">
              <button class="btn btn-ghost" id="clearBtn" type="button">Clear</button>
              <button class="btn btn-primary" id="scanBtn" type="submit">Run Analysis</button>
            </div>
          </div>
        </form>

        <!-- Result Card -->
        <div id="resultCard" class="result-card hidden" aria-live="polite">
          <div class="result-top">
            <div class="score-ring-wrap">
              <svg class="score-ring" viewBox="0 0 88 88" aria-hidden="true">
                <circle class="ring-track" cx="44" cy="44" r="36" />
                <circle class="ring-progress" id="ringProgress" cx="44" cy="44" r="36" stroke-dasharray="226.19" stroke-dashoffset="226.19" />
              </svg>
              <div class="score-ring-label">
                <span class="score-num tabular" id="resultScore">0</span>
                <span class="score-cap">/100</span>
              </div>
            </div>

            <div class="result-summary">
              <div class="result-badges">
                <span class="level-badge" id="resultLevel">LOW RISK</span>
                <span class="chip-mono" id="resultPublicId">—</span>
                <span class="chip-mono" id="resultPersisted">local</span>
              </div>
              <div class="result-preview" id="resultPreview"></div>
              <div class="result-hash tabular" id="resultHash"></div>
            </div>
          </div>

          <div id="redactedBox" class="callout callout-warn hidden">
            <div class="callout-title">Auto-Redacted Preview (Safe to Share)</div>
            <div class="callout-body mono" id="redactedText"></div>
          </div>

          <div id="rephraseBox" class="callout callout-info hidden">
            <div class="callout-title">Suggested Constructive Rephrase</div>
            <div class="callout-body" id="rephraseText"></div>
          </div>

          <div class="result-section">
            <h2 class="section-label">Triggered Signals</h2>
            <ul class="signal-list" id="signalList"></ul>
          </div>

          <div class="result-section">
            <h2 class="section-label">Recommended Actions</h2>
            <ul class="rec-list" id="recList"></ul>
          </div>
        </div>
      </section>

      <!-- RIGHT: Telemetry & Incident Triage -->
      <div class="side-stack">
        <section class="panel glass" aria-label="Telemetry chart">
          <div class="panel-header compact">
            <h2 class="panel-title">Track Telemetry</h2>
            <span class="chip-mono">Live ledger</span>
          </div>
          <div class="telemetry-bars" id="telemetryBars"></div>
          <div class="severity-bar-wrap">
            <div class="severity-bar" id="severityBar"></div>
            <div class="severity-legend" id="severityLegend"></div>
          </div>
        </section>

        <section class="panel glass" aria-label="Incident triage queue">
          <div class="panel-header compact">
            <div>
              <h2 class="panel-title">Incident Triage Queue</h2>
              <p class="panel-desc">Update analyst dispositions and notes in real time.</p>
            </div>
            <button class="btn btn-ghost btn-sm" id="refreshBtn" type="button">Refresh</button>
          </div>

          <div class="filter-bar">
            <input id="filterSearch" class="glass-input input-sm" type="search" placeholder="Search ID, preview, notes…" />
            <select id="filterTrack" class="glass-input input-sm" aria-label="Filter by track">
              <option value="">All tracks</option>
              <option value="phishing">Phishing</option>
              <option value="bullying">Cyberbullying</option>
              <option value="identity">Identity &amp; PII</option>
              <option value="misinfo">Misinformation</option>
              <option value="password">Password ZK</option>
            </select>
            <select id="filterStatus" class="glass-input input-sm" aria-label="Filter by status">
              <option value="">All statuses</option>
              <option value="open">open</option>
              <option value="quarantined">quarantined</option>
              <option value="confirmed_phish">confirmed_phish</option>
              <option value="false_positive">false_positive</option>
              <option value="resolved">resolved</option>
            </select>
          </div>

          <div class="table-wrap">
            <table class="incident-table">
              <thead>
                <tr>
                  <th>Incident</th>
                  <th>Track</th>
                  <th>Score</th>
                  <th>Status</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody id="incidentBody">
                <tr><td colspan="5" class="empty-cell">Loading incident ledger…</td></tr>
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </main>

    <!-- Domain Allowlist / Blocklist Manager -->
    <section class="panel glass lists-panel" aria-label="Domain allowlist and blocklist manager">
      <div class="panel-header compact">
        <div>
          <h2 class="panel-title">Domain Policy Lists</h2>
          <p class="panel-desc">Overrides applied during Phishing URL analysis (stored in <code>domain_lists</code>).</p>
        </div>
      </div>
      <form id="listForm" class="list-form">
        <select id="listType" class="glass-input input-sm" aria-label="List type">
          <option value="block">Blocklist</option>
          <option value="allow">Allowlist</option>
        </select>
        <input id="listPattern" class="glass-input input-sm" type="text" placeholder="example-phish.xyz" required />
        <input id="listReason" class="glass-input input-sm" type="text" placeholder="Reason (optional)" />
        <button class="btn btn-primary btn-sm" type="submit">Add Pattern</button>
      </form>
      <div class="lists-columns">
        <div>
          <div class="list-col-title text-danger">Blocklist</div>
          <ul class="policy-list" id="blockList"></ul>
        </div>
        <div>
          <div class="list-col-title text-safe">Allowlist</div>
          <ul class="policy-list" id="allowList"></ul>
        </div>
      </div>
    </section>

    <footer class="footer">
      <span>AegisAI Suite &amp; PhishGuard Lens · Swift Studios · CONNEXION '26 Stage 01</span>
      <span>Heuristic POC · Zero raw secret storage · Strict CSP &amp; parameterized PDO</span>
    </footer>
  </div>

  <!-- Analyst Triage Modal -->
  <div id="triageModal" class="modal-backdrop hidden" role="dialog" aria-modal="true" aria-labelledby="modalTitle">
    <div class="modal-card glass">
      <div class="modal-header">
        <div>
          <h3 id="modalTitle" class="panel-title">Update Incident</h3>
          <div id="modalMeta" class="chip-mono">—</div>
        </div>
        <button id="modalClose" class="btn btn-ghost btn-sm" type="button" aria-label="Close modal">Close</button>
      </div>
      <div class="modal-body">
        <div class="modal-preview" id="modalPreview"></div>
        <label class="field-label" for="modalStatus">Disposition Status</label>
        <select id="modalStatus" class="glass-input">
          <option value="open">open</option>
          <option value="quarantined">quarantined</option>
          <option value="confirmed_phish">confirmed_phish</option>
          <option value="false_positive">false_positive</option>
          <option value="resolved">resolved</option>
        </select>
        <label class="field-label" for="modalNotes">Analyst Notes</label>
        <textarea id="modalNotes" class="glass-input" rows="3" maxlength="2000" placeholder="Add verification evidence or remediation steps…"></textarea>
      </div>
      <div class="modal-footer">
        <button id="modalCancel" class="btn btn-ghost" type="button">Cancel</button>
        <button id="modalSave" class="btn btn-primary" type="button">Save Triage</button>
      </div>
    </div>
  </div>

  <div id="toast" class="toast hidden" role="status" aria-live="polite"></div>

  <script src="assets/app.js" defer></script>
</body>
</html>
