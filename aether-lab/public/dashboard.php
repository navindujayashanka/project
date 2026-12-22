<?php
/**
 * AETHER // Unified Member Portal:
 *   - Logged out: ONE clean liquid-glass card with Sign In / Register tabs
 *   - Logged in : Sleek Side Menu + 4 KPI Cards + 6 Interactive Pages:
 *       1. Overview (KPIs + Risk Trend + Verdict Donut + Attack Types Bars)
 *       2. World Map (Full Interactive Radar Map + Country Breakout + Screenshots)
 *       3. Report Threat (Text/URL + Screenshot AI Analyzer + Block/Report)
 *       4. History (Saved Personal & Evidence Ledger)
 *       5. Alerts Feed (Real-time silent community attack notifications)
 *       6. Profile & Settings (Extension Download + Regional Authorities)
 */
declare(strict_types=1);
require_once __DIR__ . '/../config/db.php';

aether_security_headers();
aether_start_session();

$authError = '';
$activeTab = isset($_GET['tab']) && $_GET['tab'] === 'register' ? 'register' : 'login';

if (isset($_GET['logout'])) {
    $_SESSION = [];
    session_destroy();
    header('Location: dashboard.php');
    exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = (string) ($_POST['action'] ?? 'login');
    $activeTab = $action === 'register' ? 'register' : 'login';
    if (!aether_verify_csrf($_POST['csrf_token'] ?? '')) {
        $authError = 'Invalid session CSRF token. Refresh and retry.';
    } else {
        $email = strtolower(trim((string) ($_POST['email'] ?? '')));
        $pass  = (string) ($_POST['password'] ?? '');
        try {
            $pdo = aether_db();
            if ($action === 'register') {
                $name = mb_substr(trim((string) ($_POST['name'] ?? '')), 0, 120, 'UTF-8');
                if ($name === '' || !filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($pass) < 8) {
                    $authError = 'Enter your name, a valid email, and a password of at least 8 characters.';
                } else {
                    $exists = $pdo->prepare('SELECT `id` FROM `users` WHERE `email` = :email LIMIT 1');
                    $exists->execute([':email' => $email]);
                    if ($exists->fetch()) {
                        $authError = 'That email is already registered. Switch to Sign In.';
                    } else {
                        $hash = password_hash($pass, PASSWORD_BCRYPT);
                        $ins = $pdo->prepare('INSERT INTO `users` (`email`, `name`, `role`, `password_hash`) VALUES (:e, :n, :r, :h)');
                        $ins->execute([':e' => $email, ':n' => $name, ':r' => 'user', ':h' => $hash]);
                        session_regenerate_id(true);
                        $_SESSION['aether_user_id'] = (int) $pdo->lastInsertId();
                        $_SESSION['aether_user_email'] = $email;
                        $_SESSION['aether_user_name'] = $name;
                        $_SESSION['aether_user_role'] = 'user';
                        header('Location: dashboard.php');
                        exit;
                    }
                }
            } elseif ($action === 'login') {
                $stmt = $pdo->prepare('SELECT `id`, `email`, `name`, `role`, `password_hash` FROM `users` WHERE `email` = :e LIMIT 1');
                $stmt->execute([':e' => $email]);
                $row = $stmt->fetch();
                if ($row && password_verify($pass, (string) $row['password_hash'])) {
                    session_regenerate_id(true);
                    $_SESSION['aether_user_id'] = (int) $row['id'];
                    $_SESSION['aether_user_email'] = (string) $row['email'];
                    $_SESSION['aether_user_name'] = (string) $row['name'];
                    $_SESSION['aether_user_role'] = (string) $row['role'];
                    header('Location: dashboard.php');
                    exit;
                }
                $authError = 'Invalid email or password.';
            }
        } catch (Throwable $e) {
            $authError = 'Database unavailable. Confirm MySQL is running and sql/install_all.sql is imported.';
        }
    }
}

$user = aether_current_user();
$csrf = aether_csrf_token();

$history = [];
$alerts = [];
$authorities = [];

if ($user !== null) {
    try {
        $pdo = aether_db();
        $hStmt = $pdo->prepare(
            'SELECT `public_id`, `domain`, `attack_type`, `redacted_preview`, `image_meta_json`, `score`, `verdict`, `provider_used`, `status`, `country_code`, `created_at`
             FROM `scans`
             WHERE `user_id` = :uid OR `user_id` IS NULL
             ORDER BY `created_at` DESC, `id` DESC
             LIMIT 50'
        );
        $hStmt->execute([':uid' => $user['id']]);
        $history = $hStmt->fetchAll();

        $alerts = $pdo->query(
            'SELECT `id`, `country_code`, `attack_type`, `domain`, `severity`, `score`, `title`, `summary`, `created_at`
             FROM `threat_notifications`
             ORDER BY `created_at` DESC
             LIMIT 30'
        )->fetchAll();

        $authorities = $pdo->query(
            'SELECT `country_code`, `agency_name`, `portal_url`, `contact_email`, `helpline`
             FROM `authorities`
             ORDER BY `country_code` ASC'
        )->fetchAll();
    } catch (Throwable $e) {
        $authError = 'Unable to load full dashboard data.';
    }
}
?><!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>PhishGuardLens // Threat Intelligence Dashboard</title>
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
        <span class="brand-name">PhishGuardLens <span class="brand-tag">// COMMAND</span></span>
      </a>
      <div class="nav-links">
        <a href="index.php" class="interactive-target">Public Lab</a>
        <a href="../api/download_extension.php" class="interactive-target">Get Extension</a>
      </div>
      <div style="display:flex;align-items:center;gap:8px;">
        <button id="themeToggleBtn" type="button" class="btn btn-sm interactive-target" style="padding:5px 11px;font-size:0.7rem;">Light</button>
        <?php if ($user): ?>
          <a href="dashboard.php?logout=1" class="live-pill interactive-target">Sign Out</a>
        <?php else: ?>
          <span class="live-pill">UNLIMITED AI</span>
        <?php endif; ?>
      </div>
    </nav>
  </header>

  <?php if ($user === null): ?>
    <main class="admin-shell">
      <div class="liquid-card auth-single-card">
        <div class="section-kicker">// AETHER Access</div>
        <h1 class="section-title" style="font-size:1.7rem;" id="authTitle">
          <?= $activeTab === 'register' ? 'Create Free Account' : 'Welcome Back' ?>
        </h1>
        <p class="section-sub" style="font-size:0.82rem;">
          Sign in once to unlock unlimited Gemini AI scans, saved history, extension auto-sync, and live alerts.
        </p>

        <div class="auth-tabs" role="tablist">
          <button type="button" class="auth-tab interactive-target <?= $activeTab === 'login' ? 'is-active' : '' ?>" data-auth-tab="login">Sign In</button>
          <button type="button" class="auth-tab interactive-target <?= $activeTab === 'register' ? 'is-active' : '' ?>" data-auth-tab="register">Register</button>
        </div>

        <?php if ($authError !== ''): ?>
          <div style="padding:10px 12px;border-radius:10px;border:1px solid rgba(244,63,94,0.45);background:rgba(244,63,94,0.12);color:#fda4af;font-size:0.78rem;margin-bottom:14px;">
            <?= htmlspecialchars($authError, ENT_QUOTES, 'UTF-8') ?>
          </div>
        <?php endif; ?>

        <form id="loginForm" method="post" action="dashboard.php" class="<?= $activeTab === 'login' ? '' : 'hidden' ?>" style="display:flex;flex-direction:column;gap:12px;">
          <input type="hidden" name="action" value="login" />
          <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf, ENT_QUOTES, 'UTF-8') ?>" />
          <div>
            <label class="field-label" for="loginEmail">Email</label>
            <input id="loginEmail" name="email" type="email" required class="aether-input" placeholder="you@example.com" />
          </div>
          <div>
            <label class="field-label" for="loginPass">Password</label>
            <input id="loginPass" name="password" type="password" required class="aether-input" placeholder="••••••••" />
          </div>
          <button type="submit" class="btn btn-glow interactive-target" style="margin-top:6px;">Sign In &rarr;</button>
        </form>

        <form id="registerForm" method="post" action="dashboard.php" class="<?= $activeTab === 'register' ? '' : 'hidden' ?>" style="display:flex;flex-direction:column;gap:12px;">
          <input type="hidden" name="action" value="register" />
          <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf, ENT_QUOTES, 'UTF-8') ?>" />
          <div>
            <label class="field-label" for="regName">Full Name</label>
            <input id="regName" name="name" type="text" required class="aether-input" placeholder="Alex Rivera" />
          </div>
          <div>
            <label class="field-label" for="regEmail">Email</label>
            <input id="regEmail" name="email" type="email" required class="aether-input" placeholder="alex@example.com" />
          </div>
          <div>
            <label class="field-label" for="regPass">Password (min 8 chars)</label>
            <input id="regPass" name="password" type="password" minlength="8" required class="aether-input" placeholder="••••••••" />
          </div>
          <button type="submit" class="btn btn-glow interactive-target" style="margin-top:6px;">Create Free Account &rarr;</button>
        </form>
      </div>
    </main>
    <script>
      (function () {
        const tabs = document.querySelectorAll('[data-auth-tab]');
        const loginForm = document.getElementById('loginForm');
        const regForm = document.getElementById('registerForm');
        const title = document.getElementById('authTitle');
        tabs.forEach((btn) => {
          btn.addEventListener('click', () => {
            const target = btn.getAttribute('data-auth-tab');
            tabs.forEach((t) => t.classList.toggle('is-active', t === btn));
            loginForm.classList.toggle('hidden', target === 'register');
            regForm.classList.toggle('hidden', target !== 'register');
            title.textContent = target === 'register' ? 'Create Free Account' : 'Welcome Back';
          });
        });
      })();
    </script>
  <?php else: ?>
    <!-- Authenticated 6-Page Dashboard with Fixed Left Collapsible Side Menu -->
    <div id="dashLayout" class="dash-layout">
      <aside class="liquid-card dash-sidebar" aria-label="Dashboard navigation">
        <div class="side-top-row">
          <div class="side-brand">WORKSPACE</div>
          <button id="sidebarCollapseBtn" type="button" class="side-collapse-btn" title="Collapse / expand sidebar" aria-label="Toggle sidebar">&#9776;</button>
        </div>
        <button type="button" class="side-link is-active" data-page="overview" title="Overview"><span class="side-num">01</span><span class="side-label">Overview</span></button>
        <button type="button" class="side-link" data-page="map" title="World Map"><span class="side-num">02</span><span class="side-label">World Map</span></button>
        <button type="button" class="side-link" data-page="report" title="Report Threat"><span class="side-num">03</span><span class="side-label">Report Threat</span></button>
        <button type="button" class="side-link" data-page="history" title="History"><span class="side-num">04</span><span class="side-label">History</span></button>
        <button type="button" class="side-link" data-page="alerts" title="Alerts Feed"><span class="side-num">05</span><span class="side-label">Alerts Feed</span></button>
        <button type="button" class="side-link" data-page="settings" title="Profile & Settings"><span class="side-num">06</span><span class="side-label">Profile &amp; Settings</span></button>
        <div style="margin-top:auto;padding:12px 10px 2px;border-top:1px solid var(--border);width:100%;">
          <a href="admin.php" class="subtle-admin-link" title="Restricted Admin Portal">Admin Access &middot;</a>
        </div>
      </aside>

      <main style="min-width:0;">
        <!-- PAGE 1: OVERVIEW (4 KPI Cards + Charts) -->
        <div id="page-overview" class="dash-page is-active">
          <div class="section-head" style="margin-bottom:16px;">
            <div>
              <div class="section-kicker">// Overview</div>
              <h1 class="section-title" style="font-size:1.9rem;">Welcome, <?= htmlspecialchars($user['name'], ENT_QUOTES, 'UTF-8') ?></h1>
            </div>
            <button id="refreshDashBtn" type="button" class="btn btn-sm btn-glow interactive-target">Refresh Live Data</button>
          </div>

          <!-- 4 Crisp KPI Cards -->
          <section class="kpi-strip">
            <div class="liquid-card metric-card">
              <div class="metric-label">Total Scans</div>
              <div class="metric-val tabular" id="admTotal">—</div>
            </div>
            <div class="liquid-card metric-card">
              <div class="metric-label">Malicious Found</div>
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

          <section class="charts-grid">
            <div class="liquid-card chart-card">
              <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
                <div class="mono" style="font-size:0.74rem;color:#fff;">SCAN HISTORY TREND</div>
                <span id="trendLatestBadge" class="verdict-pill verdict-safe">LIVE</span>
              </div>
              <svg id="trendChartSvg" class="chart-svg" viewBox="0 0 560 170"></svg>
            </div>
            <div class="liquid-card chart-card">
              <div class="mono" style="font-size:0.74rem;color:#fff;margin-bottom:8px;">VERDICT BREAKDOWN</div>
              <svg id="donutChartSvg" class="chart-svg" viewBox="0 0 220 170"></svg>
            </div>
            <div class="liquid-card chart-card">
              <div class="mono" style="font-size:0.74rem;color:#fff;margin-bottom:12px;">ATTACK TYPES</div>
              <div id="attackBarsWrap"></div>
            </div>
          </section>
        </div>

        <!-- PAGE 2: FULL WORLD MAP -->
        <div id="page-map" class="dash-page">
          <div class="section-head" style="margin-bottom:14px;">
            <div>
              <div class="section-kicker">// Global Radar</div>
              <h2 class="section-title" style="font-size:1.8rem;">Phishing World Map</h2>
              <p class="section-sub">Click any glowing country marker to see what mainly happened there, timestamps, screenshots, and regional CERT contacts.</p>
            </div>
            <span id="mapHoverInfo" class="status-chip mono">Click a marker</span>
          </div>
          <div class="liquid-card" style="padding:18px;">
            <div class="map-wrap-full">
              <img src="assets/world-map.jpg" alt="Global Phishing Threat World Map" class="world-map-img" />
              <svg id="worldMapSvg" class="world-map-overlay" viewBox="0 0 960 540" preserveAspectRatio="xMidYMid meet">
                <g id="mapArcs"></g>
                <g id="mapMarkers"></g>
              </svg>
            </div>
            <div id="countryBreakout" style="margin-top:14px;padding:14px;border-radius:12px;border:1px solid var(--border);background:rgba(255,255,255,0.03);font-size:0.8rem;color:#cbd5e1;">
              Select any country marker above to inspect detailed phishing activity, saved evidence screenshots, and matched CERT authority.
            </div>
          </div>
        </div>

        <!-- PAGE 3: REPORT THREAT -->
        <div id="page-report" class="dash-page">
          <div class="section-head" style="margin-bottom:14px;">
            <div>
              <div class="section-kicker">// Report &amp; Block</div>
              <h2 class="section-title" style="font-size:1.8rem;">Report a Phishing Threat</h2>
              <p class="section-sub">Submit a suspicious domain, text, or screenshot. AI analyzes it, saves evidence, and alerts the community silently.</p>
            </div>
          </div>
          <div class="liquid-card" style="padding:22px;max-width:740px;">
            <form id="dashReportForm" style="display:flex;flex-direction:column;gap:12px;">
              <div>
                <label class="field-label" for="dashReportInput">URL or Suspicious Message</label>
                <textarea id="dashReportInput" class="aether-input" rows="4" placeholder="Paste suspicious URL (e.g. https://fake-bank.xyz) or phishing message…"></textarea>
              </div>
              <div>
                <label class="field-label" for="dashReportImage">Optional Screenshot Evidence (PNG / JPG / WEBP, max 4 MB)</label>
                <input id="dashReportImage" type="file" accept="image/png,image/jpeg,image/webp" class="aether-input" />
              </div>
              <label style="display:flex;align-items:center;gap:8px;font-size:0.8rem;color:#cbd5e1;">
                <input id="dashAlsoBlock" type="checkbox" /> Also add domain to live browser-extension blocklist
              </label>
              <div>
                <button type="submit" class="btn btn-glow interactive-target">Analyze &amp; Save Report</button>
              </div>
              <div id="dashReportOut" class="dispatch-box hidden"></div>
            </form>
          </div>
        </div>

        <!-- PAGE 4: HISTORY -->
        <div id="page-history" class="dash-page">
          <div class="section-head" style="margin-bottom:14px;">
            <div>
              <div class="section-kicker">// Audit Ledger</div>
              <h2 class="section-title" style="font-size:1.8rem;">Scan &amp; Evidence History</h2>
            </div>
          </div>
          <div class="liquid-card" style="padding:18px;">
            <div class="table-scroll" style="max-height:520px;">
              <table class="aether-table">
                <thead><tr><th>ID</th><th>Evidence</th><th>Target</th><th>Type</th><th>Score</th><th>Verdict</th><th>Status</th></tr></thead>
                <tbody>
                  <?php foreach ($history as $h):
                    $im = !empty($h['image_meta_json']) ? json_decode((string) $h['image_meta_json'], true) : null;
                    $thumb = is_array($im) ? ($im['preview_url'] ?? '') : '';
                  ?>
                    <tr>
                      <td class="mono"><?= htmlspecialchars($h['public_id'], ENT_QUOTES, 'UTF-8') ?></td>
                      <td>
                        <?php if ($thumb): ?>
                          <a href="<?= htmlspecialchars($thumb, ENT_QUOTES, 'UTF-8') ?>" target="_blank" rel="noopener noreferrer">
                            <img class="evidence-thumb" src="<?= htmlspecialchars($thumb, ENT_QUOTES, 'UTF-8') ?>" alt="Evidence" />
                          </a>
                        <?php else: ?><span class="mono" style="color:#64748b;">—</span><?php endif; ?>
                      </td>
                      <td style="max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;"><?= htmlspecialchars((string) ($h['domain'] ?: $h['redacted_preview']), ENT_QUOTES, 'UTF-8') ?></td>
                      <td class="mono"><?= htmlspecialchars($h['attack_type'], ENT_QUOTES, 'UTF-8') ?></td>
                      <td class="mono tabular"><?= (int) $h['score'] ?></td>
                      <td class="mono"><?= htmlspecialchars($h['verdict'], ENT_QUOTES, 'UTF-8') ?></td>
                      <td class="mono"><?= htmlspecialchars($h['status'], ENT_QUOTES, 'UTF-8') ?></td>
                    </tr>
                  <?php endforeach; ?>
                </tbody>
              </table>
            </div>
          </div>
        </div>

        <!-- PAGE 5: ALERTS FEED -->
        <div id="page-alerts" class="dash-page">
          <div class="section-head" style="margin-bottom:14px;">
            <div>
              <div class="section-kicker">// Silent Real-Time Feed</div>
              <h2 class="section-title" style="font-size:1.8rem;">Community Attack Alerts</h2>
              <p class="section-sub">Auto-refreshes quietly with zero annoying sounds whenever any user reports a high-risk threat.</p>
            </div>
          </div>
          <div class="liquid-card" style="padding:18px;">
            <div style="display:flex;flex-direction:column;gap:10px;" id="dashAlertsContainer">
              <?php foreach ($alerts as $al): ?>
                <div class="clue-chip" style="margin-bottom:0;">
                  <div style="display:flex;justify-content:space-between;gap:8px;">
                    <strong style="color:<?= $al['severity'] === 'CRITICAL' ? '#f43f5e' : '#f59e0b' ?>;"><?= htmlspecialchars($al['title'], ENT_QUOTES, 'UTF-8') ?></strong>
                    <span class="mono"><?= (int) $al['score'] ?>/100</span>
                  </div>
                  <div style="font-size:0.76rem;color:#cbd5e1;margin-top:4px;"><?= htmlspecialchars($al['summary'], ENT_QUOTES, 'UTF-8') ?></div>
                  <div class="mono" style="font-size:0.68rem;color:#64748b;margin-top:4px;"><?= htmlspecialchars($al['country_code'] . ' · ' . $al['attack_type'] . ' · ' . $al['created_at'], ENT_QUOTES, 'UTF-8') ?></div>
                </div>
              <?php endforeach; ?>
            </div>
          </div>
        </div>

        <!-- PAGE 6: PROFILE, EXTENSION & AUTHORITIES -->
        <div id="page-settings" class="dash-page">
          <div class="section-head" style="margin-bottom:14px;">
            <div>
              <div class="section-kicker">// Account &amp; Tools</div>
              <h2 class="section-title" style="font-size:1.8rem;">Profile &amp; Settings</h2>
            </div>
          </div>
          <div class="vectors-grid" style="margin-bottom:18px;">
            <div class="liquid-card" style="padding:20px;">
              <div class="mono" style="font-size:0.74rem;color:var(--cyan);margin-bottom:10px;">ACCOUNT PROFILE</div>
              <div style="font-size:0.86rem;line-height:1.8;color:#cbd5e1;">
                <div><strong>Name:</strong> <?= htmlspecialchars($user['name'], ENT_QUOTES, 'UTF-8') ?></div>
                <div><strong>Email:</strong> <?= htmlspecialchars($user['email'], ENT_QUOTES, 'UTF-8') ?></div>
                <div><strong>Role:</strong> <span class="mono"><?= htmlspecialchars($user['role'], ENT_QUOTES, 'UTF-8') ?></span></div>
                <div><strong>Scan Limit:</strong> Unlimited Member Access</div>
              </div>
            </div>
            <div class="liquid-card" style="padding:20px;">
              <div class="mono" style="font-size:0.74rem;color:var(--violet);margin-bottom:10px;">BROWSER EXTENSION SYNC</div>
              <p style="font-size:0.8rem;color:#94a3b8;line-height:1.5;margin-top:0;">
                Download AETHER Shield and load it unpacked in <code>chrome://extensions</code>. Because you are already signed in here, it syncs automatically!
              </p>
              <a href="../api/download_extension.php" class="btn btn-glow btn-sm interactive-target">Download Extension (.zip)</a>
            </div>
          </div>

          <div class="liquid-card" style="padding:20px;">
            <div class="mono" style="font-size:0.74rem;color:var(--cyan);margin-bottom:10px;">OFFICIAL CERT &amp; CYBERCRIME AUTHORITIES</div>
            <div class="table-scroll">
              <table class="aether-table">
                <thead><tr><th>Country</th><th>Agency</th><th>Helpline</th><th>Email</th><th>Portal</th></tr></thead>
                <tbody>
                  <?php foreach ($authorities as $au): ?>
                    <tr>
                      <td class="mono"><?= htmlspecialchars($au['country_code'], ENT_QUOTES, 'UTF-8') ?></td>
                      <td><?= htmlspecialchars($au['agency_name'], ENT_QUOTES, 'UTF-8') ?></td>
                      <td class="mono"><?= htmlspecialchars($au['helpline'] ?: '—', ENT_QUOTES, 'UTF-8') ?></td>
                      <td class="mono"><?= $au['contact_email'] ? htmlspecialchars($au['contact_email'], ENT_QUOTES, 'UTF-8') : '—' ?></td>
                      <td><a style="color:var(--cyan);" target="_blank" rel="noopener noreferrer" href="<?= htmlspecialchars($au['portal_url'], ENT_QUOTES, 'UTF-8') ?>">Open ↗</a></td>
                    </tr>
                  <?php endforeach; ?>
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </main>
    </div>
  <?php endif; ?>

  <div id="toast" class="toast hidden" role="status"></div>
  <script src="assets/admin.js" defer></script>
</body>
</html>
