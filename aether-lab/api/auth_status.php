<?php
/**
 * AETHER // GET /api/auth_status.php
 * Lets the Manifest V3 browser extension detect whether the user is signed into
 * the main AETHER website (via session cookie).
 */

declare(strict_types=1);

require_once __DIR__ . '/../config/db.php';

aether_apply_cors('GET, OPTIONS');
if (!headers_sent()) {
    header('Access-Control-Allow-Credentials: true');
}

if (strtoupper($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET') {
    aether_json(['ok' => false, 'error' => 'Method not allowed.'], 405);
}

$user = aether_current_user();
$quota = aether_guest_quota();

aether_json([
    'ok'            => true,
    'authenticated' => $user !== null,
    'user'          => $user,
    'quota'         => $quota,
    'login_url'     => 'http://localhost/p1/aether-lab/public/dashboard.php',
]);
