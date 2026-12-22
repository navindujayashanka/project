<?php
/**
 * AETHER // Admin World-Map Intelligence Dashboard
 * Protected session authentication (password_hash / password_verify + CSRF).
 * Displays coarse country-level World Map, campaign similarity clusters,
 * AES-256-GCM decrypted audit trail, and incident triage controls.
 */
declare(strict_types=1);
require_once __DIR__ . '/../config/db.php';

aether_security_headers();
aether_start_session();

$loginError = '';

if (isset($_GET['logout'])) {
    $_SESSION = [];
    session_destroy();
    header('Location: admin.php');
    exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'login') {
    if (!aether_verify_csrf($_POST['csrf_token'] ?? '')) {
        $loginError = 'Invalid session CSRF token. Refresh and retry.';
    } else {
        $email = strtolower(trim((string) ($_POST['email'] ?? '')));
        $pass  = (string) ($_POST['password'] ?? '');
        try {
            $pdo = aether_db();
            $stmt = $pdo->prepare('SELECT `id`, `email`, `name`, `role`, `password_hash` FROM `users` WHERE `email` = :email LIMIT 1');
            $stmt->execute([':email' => $email]);
            $user = $stmt->fetch();
            if ($user && password_verify($pass, (string) $user['password_hash'])) {
                session_regenerate_id(true);
                $_SESSION['aether_user_id'] = (int) $user['id'];
                $_SESSION['aether_user_email'] = (string) $user['email'];
                $_SESSION['aether_user_name'] = (string) $user['name'];
                header('Location: admin.php');
                exit;
            }
            $loginError = 'Invalid email or password.';
        } catch (Throwable $e) {
            $loginError = 'Database unavailable. Import sql/schema.sql and create an admin user.';
        }
    }
}

$isLoggedIn = !empty($_SESSION['aether_user_id']);
$csrf = aether_csrf_token();
?><!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="aether-csrf" content="<?= htmlspecialchars($csrf, ENT_QUOTES, 'UTF-8') ?>" />
  <title>PhishGuardLens // Admin World-Map Intelligence</title>
  <link rel="icon" type="image/png" href="assets/logo.png" />
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600&family=JetBrains+Mono:wght@400;500;700&family=Space+Grotesk:wght@400;500;600;700&display=swap" rel="stylesheet" />
  <link rel="stylesheet" href="assets/app.css" />
</head>
<body>
  <div class="noise-overlay" aria-hidden="true"></div>
  <canvas id="aurora-canvas" aria-hidden="true"></canvas>

  <header class="floating-header">
    <nav class="liquid-card nav-pill">
      <a href="index.php" class="brand-link interactive-target">
        <span class="brand-orb"><img src="assets/logo.png" alt="PhishGuardLens Logo" /></span>
        <span class="brand-name">PhishGuardLens <span class="brand-tag">// ADMIN</span></span>
      </a>
      <div class="nav-links">
        <a href="index.php" class="interactive-target">&larr; Public Lab</a>
        <?php if ($isLoggedIn): ?>
          <a href="../api/incident_status.php?export=csv" class="interactive-target">Export CSV</a>
          <a href="../api/incident_status.php?export=json" class="interactive-target">JSON</a>
        <?php endif; ?>
      </div>
      <div style="display:flex;align-items:center;gap:8px;">
        <button id="themeToggleBtn" type="button" class="btn btn-sm interactive-target" style="padding:5px 11px;font-size:0.7rem;">Light</button>
        <?php if ($isLoggedIn): ?>
          <a href="admin.php?logout=1" class="live-pill interactive-target">Sign Out</a>
        <?php else: ?>
          <span class="live-pill">LOCKED</span>
        <?php endif; ?>
      </div>
    </nav>
  </header>

  <main class="admin-shell">
    <?php if (!$isLoggedIn): ?>
      <div class="liquid-card" style="max-width:440px;margin:60px auto;padding:28px;">
        <div class="section-kicker">// Restricted Console</div>
        <h1 class="section-title" style="font-size:1.75rem;">Analyst Sign-In</h1>
        <p class="section-sub" style="margin-bottom:18px;">Access encrypted AES-256-GCM audit logs, global cluster maps, and blocklist controls.</p>
        <?php if ($loginError !== ''): ?>
          <div style="padding:10px 12px;border-radius:10px;border:1px solid rgba(244,63,94,0.45);background:rgba(244,63,94,0.12);color:#fda4af;font-size:0.8rem;margin-bottom:14px;">
            <?= htmlspecialchars($loginError, ENT_QUOTES, 'UTF-8') ?>
          </div>
        <?php endif; ?>
        <form method="post" action="admin.php" style="display:flex;flex-direction:column;gap:12px;">
          <input type="hidden" name="action" value="login" />
          <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf, ENT_QUOTES, 'UTF-8') ?>" />
          <div>
            <label class="field-label" for="email">Analyst Email</label>
            <input id="email" name="email" type="email" required class="aether-input" placeholder="admin@aether.local" />
          </div>
          <div>
            <label class="field-label" for="password">Password</label>
            <input id="password" name="password" type="password" required class="aether-input" placeholder="••••••••••••" />
          </div>
          <button type="submit" class="btn btn-glow interactive-target" style="margin-top:6px;">Authenticate</button>
        </form>
        <div class="mono" style="margin-top:16px;font-size:0.68rem;color:#64748b;line-height:1.5;">
          No default password is hardcoded. Create your first admin via PHP CLI:<br />
          <code>php -r "echo password_hash('YourPass!', PASSWORD_BCRYPT);"</code>
        </div>
      </div>
    <?php else: ?>
      <div class="section-head" style="margin-bottom:20px;">
        <div>
          <div class="section-kicker">// Live Intelligence &amp; Encrypted Audit</div>
          <h1 class="section-title" style="font-size:2rem;">Global Threat Telemetry</h1>
          <p class="section-sub">Signed in as <?= htmlspecialchars((string) ($_SESSION['aether_user_email'] ?? 'admin'), ENT_QUOTES, 'UTF-8') ?>. Coordinates are coarse IP/country centroids—never street GPS.</p>
        </div>
        <button id="refreshAdminBtn" type="button" class="btn btn-sm btn-glow interactive-target">Refresh Feed</button>
      </div>

      <section class="kpi-strip">
        <div class="liquid-card metric-card">
          <div class="metric-label">Total Scans</div>
          <div class="metric-val tabular" id="admTotal">—</div>
        </div>
        <div class="liquid-card metric-card">
          <div class="metric-label">Malicious</div>
          <div class="metric-val tabular" style="color:var(--danger);" id="admMalicious">—</div>
        </div>
        <div class="liquid-card metric-card">
          <div class="metric-label">Blocked Domains</div>
          <div class="metric-val tabular" style="color:var(--cyan);" id="admBlocked">—</div>
        </div>
        <div class="liquid-card metric-card">
          <div class="metric-label">CERT Drafts</div>
          <div class="metric-val tabular" style="color:var(--warn);" id="admReports">—</div>
        </div>
      </section>

      <section class="admin-grid">
        <!-- Interactive SVG World Map -->
        <div class="liquid-card" style="padding:20px;">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
            <span class="mono" style="font-size:0.74rem;color:var(--cyan);">WORLD THREAT ORIGINS (COUNTRY CENTROIDS)</span>
            <span id="mapHoverInfo" class="mono" style="font-size:0.72rem;color:#cbd5e1;">Hover a marker</span>
          </div>
          <div class="map-wrap-full">
            <img src="assets/world-map.jpg" alt="Global Phishing Threat World Map" class="world-map-img" />
            <svg id="worldMapSvg" class="world-map-overlay" viewBox="0 0 960 540" preserveAspectRatio="xMidYMid meet" role="img" aria-label="World map of phishing origin regions">
              <g id="mapArcs"></g>
              <g id="mapMarkers"></g>
            </svg>
          </div>
          <!-- Country Attack Breakout Panel (updates on click or hover) -->
          <div id="countryBreakout" style="margin-top:12px;padding:12px;border-radius:12px;border:1px solid var(--border);background:rgba(255,255,255,0.03);font-size:0.76rem;color:#cbd5e1;">
            Click or hover any country marker above to inspect its latest attack timestamp, top campaign cluster, recent incidents, and regional reporting authority.
          </div>
        </div>

        <!-- Campaign Similarity Clusters -->
        <div class="liquid-card" style="padding:20px;">
          <div class="mono" style="font-size:0.74rem;color:var(--violet);margin-bottom:12px;">SIMILARITY CLUSTERS</div>
          <div id="clusterList" style="display:flex;flex-direction:column;gap:8px;"></div>
        </div>
      </section>

      <!-- Incident Triage Table -->
      <section class="liquid-card" style="padding:20px;margin-bottom:18px;">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:12px;">
          <span class="mono" style="font-size:0.76rem;color:#fff;">INCIDENT TRIAGE LEDGER</span>
          <select id="admStatusFilter" class="aether-input" style="width:auto;padding:6px 12px;font-size:0.78rem;">
            <option value="">All statuses</option>
            <option value="open">open</option>
            <option value="blocked">blocked</option>
            <option value="reported">reported</option>
            <option value="false_positive">false_positive</option>
            <option value="resolved">resolved</option>
          </select>
        </div>
        <div class="table-scroll">
          <table class="aether-table">
            <thead>
              <tr>
                <th>ID</th>
                <th>Domain / Preview</th>
                <th>Cluster</th>
                <th>Region</th>
                <th>Score</th>
                <th>Provider</th>
                <th>Status</th>
                <th>Update</th>
              </tr>
            </thead>
            <tbody id="admIncidentBody"></tbody>
          </table>
        </div>
      </section>

      <!-- AES-256-GCM Encrypted Audit Trail -->
      <section class="liquid-card" style="padding:20px;">
        <div class="mono" style="font-size:0.76rem;color:var(--cyan);margin-bottom:12px;">AES-256-GCM AUDIT TRAIL (DECRYPTED FOR AUTHENTICATED ANALYST)</div>
        <div class="table-scroll">
          <table class="aether-table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Actor</th>
                <th>Action</th>
                <th>Target</th>
                <th>Decrypted Detail</th>
                <th>Integrity Hash</th>
              </tr>
            </thead>
            <tbody id="admAuditBody"></tbody>
          </table>
        </div>
      </section>
    <?php endif; ?>
  </main>

  <div id="toast" class="toast hidden" role="status"></div>
  <script src="assets/admin.js" defer></script>
</body>
</html>
