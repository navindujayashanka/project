<?php
/**
 * AETHER // Developer Environment & Database Configuration Console
 * Protected by bcrypt password hash (default password configured during setup)
 * plus CSRF tokens. Lets developers switch MySQL hosts (XAMPP -> InfinityFree
 * or custom server), test PDO connections, update AI keys, sync global
 * extension API URLs, and initialize schema tables.
 */

declare(strict_types=1);

require_once __DIR__ . '/../config/app.php';

aether_security_headers();
aether_start_session();

const AETHER_DEFAULT_DEV_HASH = '$2y$10$iLOh4muTqLKSVHcKaGewXOhe7cnTkPSN4nGg1vd/zMPfYhDL/3Cei';

if (isset($_GET['logout'])) {
    unset($_SESSION['aether_dev_auth']);
    header('Location: developer.php');
    exit;
}

$message = '';
$error = '';
$localPath = dirname(__DIR__) . '/config/local.php';
$extConfigPath = dirname(__DIR__) . '/extension/config.json';

if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'dev_login') {
    if (!aether_verify_csrf($_POST['csrf_token'] ?? '')) {
        $error = 'Invalid CSRF token.';
    } else {
        $pass = (string) ($_POST['password'] ?? '');
        $cfgHash = aether_env('AETHER_DEV_HASH', 'dev_password_hash', AETHER_DEFAULT_DEV_HASH);
        if (password_verify($pass, $cfgHash)) {
            session_regenerate_id(true);
            $_SESSION['aether_dev_auth'] = true;
            header('Location: developer.php');
            exit;
        }
        $error = 'Incorrect developer password.';
    }
}

$isAuthed = !empty($_SESSION['aether_dev_auth']);
$cfg = aether_local_config();

if ($isAuthed && $_SERVER['REQUEST_METHOD'] === 'POST') {
    $act = (string) ($_POST['action'] ?? '');
    if (!aether_verify_csrf($_POST['csrf_token'] ?? '')) {
        $error = 'Invalid CSRF token. Reload and try again.';
    } elseif ($act === 'test_db') {
        $h = trim((string) ($_POST['db_host'] ?? '127.0.0.1'));
        $p = trim((string) ($_POST['db_port'] ?? '3306'));
        $n = trim((string) ($_POST['db_name'] ?? 'aether_lab'));
        $u = trim((string) ($_POST['db_user'] ?? 'root'));
        $pw = (string) ($_POST['db_pass'] ?? '');
        try {
            $testPdo = new PDO(
                sprintf('mysql:host=%s;port=%s;dbname=%s;charset=utf8mb4', $h, $p, $n),
                $u,
                $pw,
                [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_TIMEOUT => 4]
            );
            $cnt = $testPdo->query('SHOW TABLES')->rowCount();
            $message = "Connection successful ({$h}:{$p}/{$n}) — {$cnt} table(s) found.";
        } catch (Throwable $e) {
            $error = 'Connection failed: ' . $e->getMessage();
        }
    } elseif ($act === 'save_config') {
        $newCfg = [
            'db_host'                   => trim((string) ($_POST['db_host'] ?? '127.0.0.1')),
            'db_port'                   => trim((string) ($_POST['db_port'] ?? '3306')),
            'db_name'                   => trim((string) ($_POST['db_name'] ?? 'aether_lab')),
            'db_user'                   => trim((string) ($_POST['db_user'] ?? 'root')),
            'db_pass'                   => (string) ($_POST['db_pass'] ?? ($cfg['db_pass'] ?? '')),
            'gemini_api_key'            => trim((string) ($_POST['gemini_api_key'] ?? ($cfg['gemini_api_key'] ?? ''))),
            'gemini_model'              => trim((string) ($_POST['gemini_model'] ?? 'gemini-2.0-flash')),
            'groq_api_key'              => trim((string) ($_POST['groq_api_key'] ?? ($cfg['groq_api_key'] ?? ''))),
            'openrouter_api_key'        => trim((string) ($_POST['openrouter_api_key'] ?? ($cfg['openrouter_api_key'] ?? ''))),
            'enc_key'                   => (string) ($cfg['enc_key'] ?? ''),
            'extension_ids'             => trim((string) ($_POST['extension_ids'] ?? '')),
            'cors_dev_allow_extensions' => !empty($_POST['cors_dev_allow_extensions']) ? '1' : '0',
            'global_api_url'            => rtrim(trim((string) ($_POST['global_api_url'] ?? 'http://localhost/p1/aether-lab/api')), '/'),
        ];

        $export = "<?php\n/**\n * Managed by AETHER Developer Console (gitignored).\n */\nreturn " . var_export($newCfg, true) . ";\n";
        if (@file_put_contents($localPath, $export) !== false) {
            // Also sync global API URL into extension/config.json for portability
            $extJson = json_encode([
                'apiBase'   => $newCfg['global_api_url'],
                'updatedAt' => gmdate('c'),
            ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
            @file_put_contents($extConfigPath, $extJson);
            $cfg = $newCfg;
            $message = 'Saved config/local.php and updated extension/config.json!';
        } else {
            $error = 'Unable to write config/local.php. Check folder permissions.';
        }
    } elseif ($act === 'seed_demo') {
        try {
            $pdo = aether_db();
            $pdo->exec("INSERT IGNORE INTO `blocked_domains` (`domain`, `category`, `reason`, `active`) VALUES
              ('doc-sign-aether.cloud', 'phishing', 'POC seed: simulated executive spear-phish domain', 1),
              ('sso-verify-token.net', 'phishing', 'POC seed: simulated AiTM reverse-proxy login lure', 1),
              ('express-track.info', 'smishing', 'POC seed: simulated customs surcharge SMS lure', 1),
              ('xn--pple-43d.com', 'impersonation', 'POC seed: IDN punycode homograph domain', 1)");
            $pdo->exec("INSERT IGNORE INTO `scans`
              (`public_id`, `source`, `input_type`, `attack_type`, `domain`, `ioc_hash`, `similarity_key`, `redacted_preview`, `score`, `verdict`, `provider_used`, `is_fallback`, `signals_json`, `recommended_action`, `country_code`, `status`)
            VALUES
              ('AET26SEED001','web','url','spear-phishing','doc-sign-aether.cloud','11aa22bb33cc44dd55ee66ff00112233445566778899aabbccddeeff00112233','CLU-DOCSIGN-01','https://doc-sign-aether.cloud/review/99412 — Executive Q4 board sign-off lure',94,'MALICIOUS','heuristics-offline',1,JSON_ARRAY(JSON_OBJECT('label','Lookalike brand/auth domain','severity','high','detail','Domain impersonates internal DocuSign workflow.','weight',42)),'Block domain and generate CERT dispatch packet.','US','blocked'),
              ('AET26SEED002','extension','url','aitm-phishing','sso-verify-token.net','22bb33cc44dd55ee66ff00112233445566778899aabbccddeeff001122334455','CLU-SSOAITM-02','https://sso-verify-token.net/revoke-session — Fake Frankfurt sign-in alert',96,'MALICIOUS','heuristics-offline',1,JSON_ARRAY(JSON_OBJECT('label','AiTM credential proxy pattern','severity','high','detail','Path references token revocation outside official IdP.','weight',54)),'Enforce passkey/FIDO2 sign-in and block domain.','DE','reported'),
              ('AET26SEED003','context_menu','text','smishing','express-track.info','33cc44dd55ee66ff00112233445566778899aabbccddeeff0011223344556677','CLU-SMISHFEE-03','Customs hold SMS requesting $1.85 surcharge via express-track.info',88,'MALICIOUS','heuristics-offline',1,JSON_ARRAY(JSON_OBJECT('label','Micro-fee smishing lure','severity','high','detail','Small card surcharge lowers victim skepticism.','weight',46)),'Block sender URL and warn mobile recipients.','IN','blocked'),
              ('AET26SEED004','web','combined','credential-harvest','secure-kyc-update.xyz','44dd55ee66ff00112233445566778899aabbccddeeff00112233445566778899','CLU-KYCRENEW-04','Screenshot upload: fake bank KYC popup + http://secure-kyc-update.xyz',82,'MALICIOUS','heuristics-offline',1,JSON_ARRAY(JSON_OBJECT('label','Risky TLD (.xyz)','severity','medium','detail','Frequently abused in credential kits.','weight',28)),'Quarantine and prepare abuse report.','GB','open'),
              ('AET26SEED005','web','text','spear-phishing','corp-invoice-sync.top','55ee66ff00112233445566778899aabbccddeeff00112233445566778899aa00','CLU-DOCSIGN-01','Shared invoice review request pointing to corp-invoice-sync.top',58,'SUSPICIOUS','heuristics-offline',1,JSON_ARRAY(JSON_OBJECT('label','Campaign similarity cluster','severity','medium','detail','Shares lure phrasing with CLU-DOCSIGN-01.','weight',26)),'Verify sender out-of-band before opening.','SG','open'),
              ('AET26SEED006','web','url','homograph','xn--pple-43d.com','66ff00112233445566778899aabbccddeeff00112233445566778899aa001122','CLU-IDNLOOK-05','https://xn--pple-43d.com/verify — Punycode lookalike login page',91,'MALICIOUS','heuristics-offline',1,JSON_ARRAY(JSON_OBJECT('label','Punycode / IDN homograph','severity','high','detail','xn-- encoded domain mimics a major vendor.','weight',48)),'Block immediately and advise users to check URL bar.','BR','blocked'),
              ('AET26SEED007','web','url','phishing','github.com','77ff00112233445566778899aabbccddeeff00112233445566778899aa001133','CLU-CLEANREF-00','https://github.com/security — Verified platform security documentation',12,'SAFE','heuristics-offline',1,JSON_ARRAY(JSON_OBJECT('label','No threat signals matched','severity','safe','detail','HTTPS transport on recognized domain.','weight',0)),'No action required.','US','resolved')");
            $pdo->exec("INSERT IGNORE INTO `threat_notifications`
              (`scan_public_id`, `country_code`, `attack_type`, `domain`, `severity`, `score`, `title`, `summary`)
            VALUES
              ('AET26SEED001', 'US', 'spear-phishing', 'doc-sign-aether.cloud', 'CRITICAL', 94, 'Executive DocuSign Lure Reported', 'Lookalike board-deck review portal flagged in US cluster CLU-DOCSIGN-01.'),
              ('AET26SEED002', 'DE', 'aitm-phishing', 'sso-verify-token.net', 'CRITICAL', 96, 'AiTM SSO Token Proxy Active', 'Fake Frankfurt sign-in alert attempting session cookie interception.'),
              ('AET26SEED003', 'IN', 'smishing', 'express-track.info', 'HIGH', 88, 'Customs Micro-Fee Smishing Wave', 'SMS surcharge lure ($1.85) directing victims to card-harvesting link.'),
              ('AET26SEED006', 'BR', 'homograph', 'xn--pple-43d.com', 'CRITICAL', 91, 'IDN Punycode Spoof Detected', 'Encoded lookalike domain mimicking a major consumer account portal.')");
            $message = 'Example demo data inserted cleanly (scans, blocked domains, and threat alerts).';
        } catch (Throwable $e) {
            $error = 'Failed to add example data: ' . $e->getMessage();
        }
    } elseif ($act === 'clear_demo') {
        try {
            $pdo = aether_db();
            $sDel = $pdo->exec("DELETE FROM `scans` WHERE `public_id` LIKE 'AET26SEED%'");
            $nDel = $pdo->exec("DELETE FROM `threat_notifications` WHERE `scan_public_id` LIKE 'AET26SEED%'");
            $bDel = $pdo->exec("DELETE FROM `blocked_domains` WHERE `reason` LIKE 'POC seed%'");
            $message = "Removed example data ({$sDel} scans, {$nDel} alerts, {$bDel} blocked seeds). Real user data preserved.";
        } catch (Throwable $e) {
            $error = 'Failed to remove example data: ' . $e->getMessage();
        }
    } elseif ($act === 'clear_all_data') {
        try {
            $pdo = aether_db();
            $pdo->exec('DELETE FROM `user_notification_reads`');
            $pdo->exec('DELETE FROM `threat_notifications`');
            $pdo->exec('DELETE FROM `authority_reports`');
            $pdo->exec('DELETE FROM `audit_logs`');
            $pdo->exec('DELETE FROM `blocked_domains`');
            $pdo->exec('DELETE FROM `scans`');
            $message = 'Cleared all scans, alerts, reports, audit logs, and blocked domains. User accounts preserved.';
        } catch (Throwable $e) {
            $error = 'Failed to clear all data: ' . $e->getMessage();
        }
    } elseif ($act === 'init_schema') {
        $sqlFile = dirname(__DIR__) . '/sql/install_all.sql';
        if (!is_file($sqlFile)) {
            $error = 'sql/install_all.sql not found.';
        } else {
            try {
                $h = (string) ($cfg['db_host'] ?? '127.0.0.1');
                $p = (string) ($cfg['db_port'] ?? '3306');
                $n = (string) ($cfg['db_name'] ?? 'aether_lab');
                $u = (string) ($cfg['db_user'] ?? 'root');
                $pw = (string) ($cfg['db_pass'] ?? '');
                $pdo = new PDO(sprintf('mysql:host=%s;port=%s;dbname=%s;charset=utf8mb4', $h, $p, $n), $u, $pw, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
                $raw = file_get_contents($sqlFile) ?: '';
                $lines = preg_split('/\R/', $raw) ?: [];
                $clean = [];
                foreach ($lines as $line) {
                    $t = ltrim($line);
                    if (str_starts_with($t, '--') || stripos($t, 'CREATE DATABASE') === 0 || stripos($t, 'USE ') === 0) {
                        continue;
                    }
                    $clean[] = $line;
                }
                $count = 0;
                foreach (explode(';', implode("\n", $clean)) as $stmt) {
                    $stmt = trim($stmt);
                    if ($stmt === '') {
                        continue;
                    }
                    $pdo->exec($stmt);
                    $count++;
                }
                $message = "Schema initialized cleanly ({$count} statements executed on {$n}).";
            } catch (Throwable $e) {
                $error = 'Schema initialization failed: ' . $e->getMessage();
            }
        }
    }
}

$csrf = aether_csrf_token();
?><!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>PhishGuardLens // Developer Console</title>
  <link rel="icon" type="image/png" href="assets/logo.png" />
  <link rel="stylesheet" href="assets/app.css" />
</head>
<body>
  <div class="noise-overlay" aria-hidden="true"></div>
  <canvas id="aurora-canvas" aria-hidden="true"></canvas>

  <header class="floating-header">
    <nav class="liquid-card nav-pill">
      <a href="index.php" class="brand-link">
        <span class="brand-orb"><img src="assets/logo.png" alt="PhishGuardLens Logo" /></span>
        <span class="brand-name">PhishGuardLens <span class="brand-tag">// DEVELOPER</span></span>
      </a>
      <div class="nav-links">
        <a href="index.php">Public Lab</a>
        <a href="dashboard.php">Dashboard</a>
        <a href="admin.php">Admin</a>
      </div>
      <?php if ($isAuthed): ?>
        <a href="developer.php?logout=1" class="live-pill">Lock Console</a>
      <?php else: ?>
        <span class="live-pill">LOCKED</span>
      <?php endif; ?>
    </nav>
  </header>

  <main class="admin-shell">
    <?php if (!$isAuthed): ?>
      <div class="liquid-card auth-single-card">
        <div class="section-kicker">// Restricted Tool</div>
        <h1 class="section-title" style="font-size:1.65rem;">Developer Console</h1>
        <p class="section-sub" style="font-size:0.82rem;margin-bottom:16px;">Configure MySQL host credentials (XAMPP, InfinityFree, or custom), AI keys, and global extension endpoints.</p>
        <?php if ($error !== ''): ?>
          <div style="padding:10px 12px;border-radius:10px;border:1px solid rgba(244,63,94,0.45);background:rgba(244,63,94,0.12);color:#fda4af;font-size:0.78rem;margin-bottom:12px;">
            <?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?>
          </div>
        <?php endif; ?>
        <form method="post" action="developer.php" style="display:flex;flex-direction:column;gap:12px;">
          <input type="hidden" name="action" value="dev_login" />
          <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf, ENT_QUOTES, 'UTF-8') ?>" />
          <div>
            <label class="field-label" for="devPass">Developer Password</label>
            <input id="devPass" name="password" type="password" required class="aether-input" placeholder="Enter developer password" />
          </div>
          <button type="submit" class="btn btn-glow">Unlock Developer Console</button>
        </form>
      </div>
    <?php else: ?>
      <div class="section-head" style="margin-bottom:18px;">
        <div>
          <div class="section-kicker">// Environment Manager</div>
          <h1 class="section-title" style="font-size:1.95rem;">Database &amp; Extension Settings</h1>
          <p class="section-sub">Updates <code>config/local.php</code> and syncs global API URL into <code>extension/config.json</code>.</p>
        </div>
      </div>

      <?php if ($message !== ''): ?>
        <div style="padding:11px 14px;border-radius:12px;border:1px solid rgba(16,185,129,0.45);background:rgba(16,185,129,0.12);color:#6ee7b7;font-size:0.82rem;margin-bottom:16px;">
          <?= htmlspecialchars($message, ENT_QUOTES, 'UTF-8') ?>
        </div>
      <?php endif; ?>
      <?php if ($error !== ''): ?>
        <div style="padding:11px 14px;border-radius:12px;border:1px solid rgba(244,63,94,0.45);background:rgba(244,63,94,0.12);color:#fda4af;font-size:0.82rem;margin-bottom:16px;">
          <?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?>
        </div>
      <?php endif; ?>

      <form method="post" action="developer.php" class="liquid-card" style="padding:24px;display:flex;flex-direction:column;gap:18px;">
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf, ENT_QUOTES, 'UTF-8') ?>" />

        <div>
          <div class="mono" style="font-size:0.74rem;color:var(--cyan);margin-bottom:10px;">1. MYSQL DATABASE HOST &amp; CREDENTIALS</div>
          <div class="vectors-grid" style="grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;">
            <div>
              <label class="field-label" for="db_host">DB Host (e.g. sqlXXX.infinityfree.com)</label>
              <input id="db_host" name="db_host" class="aether-input" value="<?= htmlspecialchars((string) ($cfg['db_host'] ?? '127.0.0.1'), ENT_QUOTES, 'UTF-8') ?>" />
            </div>
            <div>
              <label class="field-label" for="db_port">DB Port</label>
              <input id="db_port" name="db_port" class="aether-input" value="<?= htmlspecialchars((string) ($cfg['db_port'] ?? '3306'), ENT_QUOTES, 'UTF-8') ?>" />
            </div>
            <div>
              <label class="field-label" for="db_name">DB Name</label>
              <input id="db_name" name="db_name" class="aether-input" value="<?= htmlspecialchars((string) ($cfg['db_name'] ?? 'aether_lab'), ENT_QUOTES, 'UTF-8') ?>" />
            </div>
            <div>
              <label class="field-label" for="db_user">DB User</label>
              <input id="db_user" name="db_user" class="aether-input" value="<?= htmlspecialchars((string) ($cfg['db_user'] ?? 'root'), ENT_QUOTES, 'UTF-8') ?>" />
            </div>
            <div>
              <label class="field-label" for="db_pass">DB Password</label>
              <input id="db_pass" name="db_pass" type="password" class="aether-input" value="<?= htmlspecialchars((string) ($cfg['db_pass'] ?? ''), ENT_QUOTES, 'UTF-8') ?>" />
            </div>
          </div>
        </div>

        <div>
          <div class="mono" style="font-size:0.74rem;color:var(--cyan);margin-bottom:10px;">2. GLOBAL EXTENSION BACKEND &amp; CORS</div>
          <div class="vectors-grid" style="gap:12px;">
            <div>
              <label class="field-label" for="global_api_url">Global Extension API Base URL</label>
              <input id="global_api_url" name="global_api_url" class="aether-input" value="<?= htmlspecialchars((string) ($cfg['global_api_url'] ?? 'http://localhost/p1/aether-lab/api'), ENT_QUOTES, 'UTF-8') ?>" />
            </div>
            <div>
              <label class="field-label" for="extension_ids">Pinned Extension IDs (comma-separated)</label>
              <input id="extension_ids" name="extension_ids" class="aether-input" value="<?= htmlspecialchars((string) ($cfg['extension_ids'] ?? ''), ENT_QUOTES, 'UTF-8') ?>" />
            </div>
          </div>
          <label style="display:inline-flex;align-items:center;gap:8px;font-size:0.8rem;color:#cbd5e1;margin-top:10px;">
            <input type="checkbox" name="cors_dev_allow_extensions" value="1" <?= !empty($cfg['cors_dev_allow_extensions']) && $cfg['cors_dev_allow_extensions'] !== '0' ? 'checked' : '' ?> />
            Allow unpacked Chrome extensions (dev mode CORS)
          </label>
        </div>

        <div>
          <div class="mono" style="font-size:0.74rem;color:var(--cyan);margin-bottom:10px;">3. OPTIONAL FREE AI PROVIDER KEYS</div>
          <div class="vectors-grid" style="gap:12px;">
            <div>
              <label class="field-label" for="gemini_api_key">Gemini API Key</label>
              <input id="gemini_api_key" name="gemini_api_key" type="password" class="aether-input" value="<?= htmlspecialchars((string) ($cfg['gemini_api_key'] ?? ''), ENT_QUOTES, 'UTF-8') ?>" />
            </div>
            <div>
              <label class="field-label" for="gemini_model">Gemini Model</label>
              <input id="gemini_model" name="gemini_model" class="aether-input" value="<?= htmlspecialchars((string) ($cfg['gemini_model'] ?? 'gemini-2.0-flash'), ENT_QUOTES, 'UTF-8') ?>" />
            </div>
            <div>
              <label class="field-label" for="groq_api_key">Groq API Key (fallback)</label>
              <input id="groq_api_key" name="groq_api_key" type="password" class="aether-input" value="<?= htmlspecialchars((string) ($cfg['groq_api_key'] ?? ''), ENT_QUOTES, 'UTF-8') ?>" />
            </div>
            <div>
              <label class="field-label" for="openrouter_api_key">OpenRouter API Key (fallback)</label>
              <input id="openrouter_api_key" name="openrouter_api_key" type="password" class="aether-input" value="<?= htmlspecialchars((string) ($cfg['openrouter_api_key'] ?? ''), ENT_QUOTES, 'UTF-8') ?>" />
            </div>
          </div>
        </div>

        <div style="display:flex;gap:10px;flex-wrap:wrap;padding-top:8px;border-top:1px solid var(--border);">
          <button type="submit" name="action" value="test_db" class="btn btn-sm">Test DB Connection</button>
          <button type="submit" name="action" value="save_config" class="btn btn-glow btn-sm">Save &amp; Sync Extension Config</button>
          <button type="submit" name="action" value="init_schema" class="btn btn-warn btn-sm">Initialize Schema on Current DB</button>
        </div>

        <div style="padding-top:14px;border-top:1px solid var(--border);">
          <div class="mono" style="font-size:0.74rem;color:var(--cyan);margin-bottom:10px;">4. DEMO / EXAMPLE DATA CONTROLS</div>
          <div style="display:flex;gap:10px;flex-wrap:wrap;">
            <button type="submit" name="action" value="seed_demo" class="btn btn-sm">Add Example Data</button>
            <button type="submit" name="action" value="clear_demo" class="btn btn-warn btn-sm">Remove Example Data Only</button>
            <button type="submit" name="action" value="clear_all_data" class="btn btn-danger btn-sm" onclick="return confirm('Delete ALL scans, alerts, reports, audit logs, and blocked domains? User accounts will be kept.');">Clear ALL Threat Data</button>
          </div>
        </div>
      </form>
    <?php endif; ?>
  </main>
</body>
</html>
