<?php
/**
 * AETHER // GET /api/blocklist.php
 * Lightweight JSON feed consumed by the Manifest V3 browser extension.
 */

declare(strict_types=1);

require_once __DIR__ . '/../config/db.php';

aether_apply_cors('GET, OPTIONS');
if (strtoupper($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET') {
    aether_json(['ok' => false, 'error' => 'Method not allowed.'], 405);
}
aether_rate_limit('aether_blocklist', 120, 60);

try {
    $pdo = aether_db();
    $stmt = $pdo->query(
        'SELECT `domain`, `category`, `reason`, `created_at`
         FROM `blocked_domains`
         WHERE `active` = 1
         ORDER BY `id` DESC
         LIMIT 500'
    );
    $rows = $stmt->fetchAll();

    aether_json([
        'ok'         => true,
        'updated_at' => gmdate('c'),
        'count'      => count($rows),
        'domains'    => $rows,
    ]);
} catch (Throwable $e) {
    // Graceful seed fallback so extension demos keep working even without MySQL
    aether_json([
        'ok'         => true,
        'fallback'   => true,
        'updated_at' => gmdate('c'),
        'count'      => 3,
        'domains'    => [
            ['domain' => 'doc-sign-aether.cloud', 'category' => 'phishing', 'reason' => 'POC seed rule'],
            ['domain' => 'sso-verify-token.net', 'category' => 'phishing', 'reason' => 'POC seed rule'],
            ['domain' => 'express-track.info', 'category' => 'smishing', 'reason' => 'POC seed rule'],
        ],
    ]);
}
