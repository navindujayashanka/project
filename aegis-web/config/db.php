<?php
/**
 * AegisAI Suite — Database, Security Headers & Rate Limiting Configuration
 * Brand: Swift Studios | Event: CONNEXION '26 Stage 01
 *
 * Configuration priority (no hardcoded secrets):
 *   1. Environment variables: AEGIS_DB_HOST, AEGIS_DB_PORT, AEGIS_DB_NAME,
 *      AEGIS_DB_USER, AEGIS_DB_PASS
 *   2. Optional untracked override file: aegis-web/config/local.php returning
 *      an associative array with keys: db_host, db_port, db_name, db_user, db_pass,
 *      extension_ids, allowed_origins, cors_dev_allow_extensions, enrich_endpoint,
 *      enrich_api_key.
 *   3. Local XAMPP MySQL defaults for non-secret fields (empty password).
 */

declare(strict_types=1);

if (!defined('AEGIS_BOOTSTRAPPED')) {
    define('AEGIS_BOOTSTRAPPED', true);
}

/**
 * Load optional local configuration override once.
 *
 * @return array<string, mixed>
 */
function aegis_local_config(): array
{
    static $cfg = null;
    if ($cfg !== null) {
        return $cfg;
    }

    $localPath = __DIR__ . '/local.php';
    if (is_file($localPath) && is_readable($localPath)) {
        $loaded = require $localPath;
        $cfg = is_array($loaded) ? $loaded : [];
    } else {
        $cfg = [];
    }
    return $cfg;
}

/**
 * Read a setting from env var, local.php, or fallback default.
 */
function aegis_config(string $envKey, string $localKey, string $default = ''): string
{
    $env = getenv($envKey);
    if ($env !== false && $env !== '') {
        return (string) $env;
    }

    $local = aegis_local_config();
    if (isset($local[$localKey]) && is_scalar($local[$localKey])) {
        return (string) $local[$localKey];
    }

    return $default;
}

/**
 * Singleton PDO MySQL connection with strict security attributes.
 */
function aegis_db(): PDO
{
    static $pdo = null;
    if ($pdo instanceof PDO) {
        return $pdo;
    }

    $host = aegis_config('AEGIS_DB_HOST', 'db_host', '127.0.0.1');
    $port = aegis_config('AEGIS_DB_PORT', 'db_port', '3306');
    $name = aegis_config('AEGIS_DB_NAME', 'db_name', 'aegis_suite');
    $user = aegis_config('AEGIS_DB_USER', 'db_user', 'root');
    $pass = aegis_config('AEGIS_DB_PASS', 'db_pass', '');

    $dsn = sprintf('mysql:host=%s;port=%s;dbname=%s;charset=utf8mb4', $host, $port, $name);

    $pdo = new PDO($dsn, $user, $pass, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false,
    ]);

    return $pdo;
}

/**
 * Apply baseline security headers to API responses.
 */
function aegis_apply_security_headers(): void
{
    if (headers_sent()) {
        return;
    }
    header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: strict-origin-when-cross-origin');
    header('X-Frame-Options: DENY');
    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
    header('Pragma: no-cache');
}

/**
 * Emit a JSON response and terminate execution cleanly.
 *
 * @param array<string, mixed> $payload
 */
function aegis_json_response(array $payload, int $status = 200): never
{
    aegis_apply_security_headers();
    if (!headers_sent()) {
        http_response_code($status);
        header('Content-Type: application/json; charset=utf-8');
    }
    echo json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
    exit;
}

/**
 * Decode JSON request body safely with a hard byte cap.
 *
 * @return array<string, mixed>
 */
function aegis_read_json_body(int $maxBytes = 65536): array
{
    $raw = file_get_contents('php://input', false, null, 0, $maxBytes + 1);
    if ($raw === false || $raw === '') {
        return [];
    }
    if (strlen($raw) > $maxBytes) {
        aegis_json_response([
            'ok'    => false,
            'error' => 'Payload exceeds maximum allowed size.',
        ], 413);
    }

    $decoded = json_decode($raw, true);
    if (!is_array($decoded)) {
        aegis_json_response([
            'ok'    => false,
            'error' => 'Invalid JSON request body.',
        ], 400);
    }
    return $decoded;
}

/**
 * Best-effort client IP lookup for rate limiting (does not trust arbitrary headers).
 */
function aegis_client_ip(): string
{
    $ip = $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1';
    return filter_var($ip, FILTER_VALIDATE_IP) ? $ip : '0.0.0.0';
}

/**
 * Per-IP fixed-window rate limiter using atomic file locks in sys_get_temp_dir().
 * Returns HTTP 429 with Retry-After header when exceeded.
 */
function aegis_rate_limit(string $scope, int $maxRequests = 60, int $windowSeconds = 60): void
{
    $ip = aegis_client_ip();
    $bucketKey = hash('sha256', 'aegis_rl|' . $scope . '|' . $ip);
    $dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'aegis_ratelimit';

    if (!is_dir($dir)) {
        @mkdir($dir, 0700, true);
    }

    $file = $dir . DIRECTORY_SEPARATOR . $bucketKey . '.json';
    $fh = @fopen($file, 'c+');
    if ($fh === false) {
        // Fail open gracefully if temp directory is unwritable in restricted sandbox
        return;
    }

    if (!flock($fh, LOCK_EX)) {
        fclose($fh);
        return;
    }

    $now = time();
    $contents = stream_get_contents($fh);
    $state = is_string($contents) && $contents !== '' ? json_decode($contents, true) : null;

    if (!is_array($state) || !isset($state['start'], $state['count']) || ($now - (int) $state['start']) >= $windowSeconds) {
        $state = ['start' => $now, 'count' => 0];
    }

    $state['count'] = (int) $state['count'] + 1;
    $remaining = max(0, $maxRequests - $state['count']);
    $resetIn = max(1, $windowSeconds - ($now - (int) $state['start']));

    ftruncate($fh, 0);
    rewind($fh);
    fwrite($fh, json_encode($state));
    fflush($fh);
    flock($fh, LOCK_UN);
    fclose($fh);

    if (!headers_sent()) {
        header('X-RateLimit-Limit: ' . $maxRequests);
        header('X-RateLimit-Remaining: ' . $remaining);
        header('X-RateLimit-Reset: ' . $resetIn);
    }

    if ($state['count'] > $maxRequests) {
        if (!headers_sent()) {
            header('Retry-After: ' . $resetIn);
        }
        aegis_json_response([
            'ok'          => false,
            'error'       => 'Rate limit exceeded. Please retry shortly.',
            'retry_after' => $resetIn,
        ], 429);
    }
}

/**
 * Generate a 12-character uppercase public incident ID (e.g. AEG9F42C81B0).
 */
function aegis_generate_public_id(): string
{
    return 'AEG' . strtoupper(substr(bin2hex(random_bytes(5)), 0, 9));
}

/**
 * Enforce HTTP method allowlist.
 *
 * @param array<int, string> $allowed
 */
function aegis_require_method(array $allowed): void
{
    $method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');
    if (!in_array($method, $allowed, true)) {
        if (!headers_sent()) {
            header('Allow: ' . implode(', ', $allowed));
        }
        aegis_json_response([
            'ok'    => false,
            'error' => 'Method not allowed.',
        ], 405);
    }
}
