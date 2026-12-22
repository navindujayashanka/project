<?php
/**
 * AETHER // AI Phishing Threat Lab — Core App Config, AES-256-GCM & Security Helpers
 *
 * Configuration priority (never hardcode secrets in tracked files):
 *   1. Environment variables (GEMINI_API_KEY, GROQ_API_KEY, OPENROUTER_API_KEY,
 *      AETHER_ENC_KEY, AETHER_DB_HOST, AETHER_DB_NAME, AETHER_DB_USER, AETHER_DB_PASS,
 *      AETHER_EXTENSION_IDS, AETHER_CORS_DEV_ALLOW_EXTENSIONS)
 *   2. Optional untracked override: aether-lab/config/local.php
 *   3. Safe local development defaults (empty API keys, deterministic fallback).
 */

declare(strict_types=1);

if (!defined('AETHER_BOOT')) {
    define('AETHER_BOOT', true);
}

/**
 * Load untracked local.php overrides once.
 *
 * @return array<string, mixed>
 */
function aether_local_config(): array
{
    static $cfg = null;
    if ($cfg !== null) {
        return $cfg;
    }
    $path = __DIR__ . '/local.php';
    if (is_file($path) && is_readable($path)) {
        $loaded = require $path;
        $cfg = is_array($loaded) ? $loaded : [];
    } else {
        $cfg = [];
    }
    return $cfg;
}

/**
 * Retrieve config string from environment, local.php, or default.
 */
function aether_env(string $envKey, string $localKey = '', string $default = ''): string
{
    $val = getenv($envKey);
    if ($val !== false && $val !== '') {
        return (string) $val;
    }
    $local = aether_local_config();
    $lk = $localKey !== '' ? $localKey : strtolower($envKey);
    if (isset($local[$lk]) && is_scalar($local[$lk])) {
        return (string) $local[$lk];
    }
    return $default;
}

/**
 * Derive a 32-byte key for AES-256-GCM encryption at rest.
 * In production, always provide a strong random 32-byte base64 key in AETHER_ENC_KEY.
 */
function aether_encryption_key(): string
{
    $configured = aether_env('AETHER_ENC_KEY', 'enc_key', '');
    if ($configured !== '') {
        $decoded = base64_decode($configured, true);
        if (is_string($decoded) && strlen($decoded) === 32) {
            return $decoded;
        }
        return hash('sha256', $configured, true);
    }
    // POC local fallback derived from install path + host (NOT for production secrets)
    return hash('sha256', 'aether-poc-local|' . __DIR__ . '|' . php_uname('n'), true);
}

/**
 * Encrypt sensitive text using AES-256-GCM (authenticated encryption).
 * Output format: "v1:" + base64(12-byte IV || 16-byte tag || ciphertext).
 */
function aether_encrypt(string $plaintext): string
{
    if ($plaintext === '') {
        return '';
    }
    $key = aether_encryption_key();
    $iv = random_bytes(12);
    $tag = '';
    $ciphertext = openssl_encrypt($plaintext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
    if ($ciphertext === false) {
        throw new RuntimeException('AES-256-GCM encryption failed.');
    }
    return 'v1:' . base64_encode($iv . $tag . $ciphertext);
}

/**
 * Decrypt AES-256-GCM payload produced by aether_encrypt().
 */
function aether_decrypt(?string $encoded): string
{
    if ($encoded === null || $encoded === '') {
        return '';
    }
    if (!str_starts_with($encoded, 'v1:')) {
        return '[unencrypted-legacy]';
    }
    $raw = base64_decode(substr($encoded, 3), true);
    if (!is_string($raw) || strlen($raw) < 29) {
        return '[decryption-error]';
    }
    $iv = substr($raw, 0, 12);
    $tag = substr($raw, 12, 16);
    $ciphertext = substr($raw, 28);
    $plain = openssl_decrypt($ciphertext, 'aes-256-gcm', aether_encryption_key(), OPENSSL_RAW_DATA, $iv, $tag);
    return $plain === false ? '[integrity-check-failed]' : $plain;
}

/**
 * Start a hardened PHP session for admin.php and CSRF endpoints.
 */
function aether_start_session(): void
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }
    $isHttps = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';
    session_set_cookie_params([
        'lifetime' => 0,
        'path'     => '/',
        'secure'   => $isHttps,
        'httponly' => true,
        'samesite' => 'Strict',
    ]);
    session_start();
}

function aether_csrf_token(): string
{
    aether_start_session();
    if (empty($_SESSION['aether_csrf']) || !is_string($_SESSION['aether_csrf'])) {
        $_SESSION['aether_csrf'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['aether_csrf'];
}

function aether_verify_csrf(?string $token): bool
{
    aether_start_session();
    if (empty($_SESSION['aether_csrf']) || !is_string($token) || $token === '') {
        return false;
    }
    return hash_equals($_SESSION['aether_csrf'], $token);
}

/**
 * Apply baseline security headers.
 */
function aether_security_headers(): void
{
    if (headers_sent()) {
        return;
    }
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: strict-origin-when-cross-origin');
    header('Cache-Control: no-store, no-cache, must-revalidate');
}

/**
 * Strict CORS allowlist supporting same-origin and chrome-extension://<ID>.
 */
function aether_apply_cors(string $methods = 'GET, POST, OPTIONS'): void
{
    aether_security_headers();
    $origin = trim((string) ($_SERVER['HTTP_ORIGIN'] ?? ''));
    $reqMethod = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');

    if ($origin !== '') {
        $allowed = false;

        // Same-origin
        $po = parse_url($origin);
        $hostHeader = (string) ($_SERVER['HTTP_HOST'] ?? '');
        if ($hostHeader !== '' && is_array($po) && in_array(strtolower((string) ($po['scheme'] ?? '')), ['http', 'https'], true)) {
            $ps = parse_url('http://' . $hostHeader);
            if (strtolower((string) ($po['host'] ?? '')) === strtolower((string) ($ps['host'] ?? ''))) {
                $allowed = true;
            }
        }

        // Explicit extension IDs
        if (!$allowed && preg_match('#^chrome-extension://([a-p]{32})$#', $origin, $m)) {
            $extIds = aether_env('AETHER_EXTENSION_IDS', 'extension_ids', '');
            foreach (explode(',', $extIds) as $id) {
                $clean = strtolower(trim($id));
                if ($clean !== '' && hash_equals($clean, $m[1])) {
                    $allowed = true;
                    break;
                }
            }
            // Optional dev-only toggle for unpacked extension demos
            $devToggle = strtolower(aether_env('AETHER_CORS_DEV_ALLOW_EXTENSIONS', 'cors_dev_allow_extensions', '0'));
            if (!$allowed && in_array($devToggle, ['1', 'true', 'yes', 'on'], true)) {
                $allowed = true;
                header('X-Aether-CORS: dev-extension-mode');
            }
        }

        if ($allowed) {
            header('Access-Control-Allow-Origin: ' . $origin);
            header('Access-Control-Allow-Credentials: true');
            header('Vary: Origin');
            header('Access-Control-Allow-Methods: ' . $methods);
            header('Access-Control-Allow-Headers: Content-Type, X-CSRF-Token, X-Aether-Source');
            header('Access-Control-Max-Age: 600');
        } elseif ($reqMethod === 'OPTIONS') {
            http_response_code(403);
            header('Content-Type: application/json; charset=utf-8');
            echo json_encode(['ok' => false, 'error' => 'Origin rejected by AETHER CORS policy.']);
            exit;
        }
    }

    if ($reqMethod === 'OPTIONS') {
        http_response_code(204);
        exit;
    }
}

/**
 * Emit JSON response and terminate cleanly.
 *
 * @param array<string, mixed> $payload
 */
function aether_json(array $payload, int $status = 200): never
{
    aether_security_headers();
    if (!headers_sent()) {
        http_response_code($status);
        header('Content-Type: application/json; charset=utf-8');
    }
    echo json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
    exit;
}

/**
 * Neutralize spreadsheet formula injection (=, +, -, @, tab, CR).
 */
function aether_csv_safe(mixed $val): string
{
    $s = (string) ($val ?? '');
    if ($s !== '' && preg_match('/^[=+\-@\t\r]/', $s)) {
        return "'" . $s;
    }
    return $s;
}

/**
 * Per-IP fixed-window file-locked rate limiter (HTTP 429).
 */
function aether_rate_limit(string $scope, int $max = 60, int $windowSec = 60): void
{
    $ip = $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1';
    if (!filter_var($ip, FILTER_VALIDATE_IP)) {
        $ip = '0.0.0.0';
    }
    $dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'aether_rl';
    if (!is_dir($dir)) {
        @mkdir($dir, 0700, true);
    }
    $file = $dir . DIRECTORY_SEPARATOR . hash('sha256', $scope . '|' . $ip) . '.json';
    $fh = @fopen($file, 'c+');
    if ($fh === false) {
        return;
    }
    if (!flock($fh, LOCK_EX)) {
        fclose($fh);
        return;
    }
    $now = time();
    $raw = stream_get_contents($fh);
    $st = is_string($raw) && $raw !== '' ? json_decode($raw, true) : null;
    if (!is_array($st) || !isset($st['s'], $st['c']) || ($now - (int) $st['s']) >= $windowSec) {
        $st = ['s' => $now, 'c' => 0];
    }
    $st['c'] = (int) $st['c'] + 1;
    $retry = max(1, $windowSec - ($now - (int) $st['s']));
    ftruncate($fh, 0);
    rewind($fh);
    fwrite($fh, json_encode($st));
    fflush($fh);
    flock($fh, LOCK_UN);
    fclose($fh);

    if ($st['c'] > $max) {
        header('Retry-After: ' . $retry);
        aether_json(['ok' => false, 'error' => 'Rate limit exceeded. Retry shortly.', 'retry_after' => $retry], 429);
    }
}

function aether_public_id(string $prefix = 'AET'): string
{
    return $prefix . strtoupper(substr(bin2hex(random_bytes(5)), 0, 9));
}

function aether_extract_domain(string $input): string
{
    $text = trim($input);
    if ($text === '') {
        return '';
    }
    if (preg_match('#https?://[^\s<>"\']+#i', $text, $m)) {
        $host = parse_url($m[0], PHP_URL_HOST);
        return is_string($host) ? strtolower(trim($host, '.')) : '';
    }
    if (preg_match('#^(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/.*)?$#i', $text)) {
        $host = parse_url('http://' . $text, PHP_URL_HOST);
        return is_string($host) ? strtolower(trim($host, '.')) : '';
    }
    if (preg_match('/[A-Z0-9._%+-]+@([A-Z0-9.-]+\.[A-Z]{2,})/i', $text, $m)) {
        return strtolower(trim($m[1], '.'));
    }
    return '';
}

/**
 * Derive coarse 2-letter country code from optional client header or safe default.
 * Never claims street-level GPS accuracy.
 */
function aether_country_code(): string
{
    $candidates = ['HTTP_CF_IPCOUNTRY', 'HTTP_X_COUNTRY_CODE'];
    foreach ($candidates as $h) {
        $v = strtoupper(trim((string) ($_SERVER[$h] ?? '')));
        if (preg_match('/^[A-Z]{2}$/', $v) && $v !== 'XX') {
            return $v;
        }
    }
    return 'IN'; // Local XAMPP POC default marker
}

const AETHER_GUEST_SCAN_LIMIT = 5;

/**
 * Current authenticated user (standard user, analyst, or admin) or null.
 *
 * @return array{id: int, email: string, name: string, role: string}|null
 */
function aether_current_user(): ?array
{
    aether_start_session();
    if (empty($_SESSION['aether_user_id'])) {
        return null;
    }
    return [
        'id'    => (int) $_SESSION['aether_user_id'],
        'email' => (string) ($_SESSION['aether_user_email'] ?? ''),
        'name'  => (string) ($_SESSION['aether_user_name'] ?? 'Member'),
        'role'  => (string) ($_SESSION['aether_user_role'] ?? 'user'),
    ];
}

/**
 * Read guest quick-scan usage from both PHP session and HTTP-only cookie.
 *
 * @return array{used: int, limit: int, remaining: int, is_authenticated: bool}
 */
function aether_guest_quota(): array
{
    $user = aether_current_user();
    if ($user !== null) {
        return ['used' => 0, 'limit' => 0, 'remaining' => -1, 'is_authenticated' => true];
    }
    $sessCount = (int) ($_SESSION['aether_guest_scans'] ?? 0);
    $cookieCount = isset($_COOKIE['aether_guest_scans']) ? (int) $_COOKIE['aether_guest_scans'] : 0;
    $used = max(0, max($sessCount, $cookieCount));
    $remaining = max(0, AETHER_GUEST_SCAN_LIMIT - $used);
    return [
        'used'             => $used,
        'limit'            => AETHER_GUEST_SCAN_LIMIT,
        'remaining'        => $remaining,
        'is_authenticated' => false,
    ];
}

/**
 * Increment guest scan counter in both session and HTTP-only cookie.
 *
 * @return array{used: int, limit: int, remaining: int, is_authenticated: bool}
 */
function aether_increment_guest_scans(): array
{
    $quota = aether_guest_quota();
    if ($quota['is_authenticated']) {
        return $quota;
    }
    $newUsed = $quota['used'] + 1;
    $_SESSION['aether_guest_scans'] = $newUsed;
    if (!headers_sent()) {
        $isHttps = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';
        setcookie('aether_guest_scans', (string) $newUsed, [
            'expires'  => time() + (30 * 86400),
            'path'     => '/',
            'secure'   => $isHttps,
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
    }
    return [
        'used'             => $newUsed,
        'limit'            => AETHER_GUEST_SCAN_LIMIT,
        'remaining'        => max(0, AETHER_GUEST_SCAN_LIMIT - $newUsed),
        'is_authenticated' => false,
    ];
}

/**
 * Infer a concise attack category from text/domain for map breakouts & alerts.
 */
function aether_classify_attack_type(string $domain, string $text): string
{
    $lower = strtolower($domain . ' ' . $text);
    if (str_contains($domain, 'xn--')) return 'homograph';
    if (preg_match('/(sms|customs|package|surcharge|delivery|express-track)/', $lower)) return 'smishing';
    if (preg_match('/(sso|revoke-session|token|mfa|new sign-in)/', $lower)) return 'aitm-phishing';
    if (preg_match('/(board deck|doc-sign|docusign|invoice|ceo|cfo|signature)/', $lower)) return 'spear-phishing';
    if (preg_match('/(qr|scan code|upi)/', $lower)) return 'qr-phishing';
    if (preg_match('/(otp|kyc|password|bank|wallet)/', $lower)) return 'credential-harvest';
    return 'phishing';
}
