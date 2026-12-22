<?php
/**
 * AETHER // POST /api/block.php
 * Adds or removes a domain from blocked_domains (immediately synced via api/blocklist.php).
 */

declare(strict_types=1);

require_once __DIR__ . '/../config/db.php';

aether_apply_cors('POST, OPTIONS');
if (strtoupper($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    aether_json(['ok' => false, 'error' => 'Method not allowed.'], 405);
}
aether_rate_limit('aether_block', 40, 60);

$raw = file_get_contents('php://input', false, null, 0, 16384);
$body = is_string($raw) && $raw !== '' ? json_decode($raw, true) : [];
if (!is_array($body)) {
    aether_json(['ok' => false, 'error' => 'Invalid JSON body.'], 400);
}

$action = strtolower(trim((string) ($body['action'] ?? 'block')));
$domain = aether_extract_domain((string) ($body['domain'] ?? ''));
if ($domain === '') {
    $candidate = strtolower(trim((string) ($body['domain'] ?? ''), " \t\n\r./"));
    if (preg_match('/^[a-z0-9.-]+\.[a-z]{2,}$/', $candidate)) {
        $domain = $candidate;
    }
}

if ($domain === '' || strlen($domain) > 253) {
    aether_json(['ok' => false, 'error' => 'A valid domain name is required (e.g. suspicious-login.xyz).'], 400);
}

$category = strtolower(trim((string) ($body['category'] ?? 'phishing')));
if (!in_array($category, ['phishing', 'smishing', 'malware', 'impersonation', 'spam'], true)) {
    $category = 'phishing';
}
$reason = mb_substr(trim((string) ($body['reason'] ?? 'Blocked via AETHER Threat Lab')), 0, 250, 'UTF-8');
$publicId = strtoupper(trim((string) ($body['public_id'] ?? '')));

try {
    $pdo = aether_db();
    $pdo->beginTransaction();

    if ($action === 'unblock') {
        $upd = $pdo->prepare('UPDATE `blocked_domains` SET `active` = 0 WHERE `domain` = :domain');
        $upd->execute([':domain' => $domain]);
        $logAction = 'domain_unblocked';
    } else {
        $sourceScanId = null;
        if ($publicId !== '' && preg_match('/^[A-Z0-9]{8,12}$/', $publicId)) {
            $find = $pdo->prepare('SELECT `id` FROM `scans` WHERE `public_id` = :pid LIMIT 1');
            $find->execute([':pid' => $publicId]);
            $row = $find->fetch();
            if ($row) {
                $sourceScanId = (int) $row['id'];
                $sUpd = $pdo->prepare("UPDATE `scans` SET `status` = 'blocked' WHERE `id` = :id");
                $sUpd->execute([':id' => $sourceScanId]);
            }
        }

        $ins = $pdo->prepare(
            'INSERT INTO `blocked_domains` (`domain`, `category`, `reason`, `source_scan_id`, `active`)
             VALUES (:domain, :category, :reason, :source_scan_id, 1)
             ON DUPLICATE KEY UPDATE
               `category` = VALUES(`category`),
               `reason` = VALUES(`reason`),
               `active` = 1'
        );
        $ins->execute([
            ':domain'         => $domain,
            ':category'       => $category,
            ':reason'         => $reason,
            ':source_scan_id' => $sourceScanId,
        ]);
        $logAction = 'domain_blocked';
    }

    $audit = $pdo->prepare(
        'INSERT INTO `audit_logs` (`actor`, `action`, `target_ref`, `encrypted_detail`, `entry_hash`)
         VALUES (:actor, :action, :target, :enc, :hash)'
    );
    $audit->execute([
        ':actor'  => 'analyst_or_user',
        ':action' => $logAction,
        ':target' => $domain,
        ':enc'    => aether_encrypt(json_encode(['domain' => $domain, 'category' => $category, 'reason' => $reason])),
        ':hash'   => hash('sha256', $logAction . '|' . $domain . '|' . time()),
    ]);

    $pdo->commit();

    aether_json([
        'ok'       => true,
        'action'   => $logAction,
        'domain'   => $domain,
        'category' => $category,
        'active'   => $action !== 'unblock',
    ]);
} catch (Throwable $e) {
    if (isset($pdo) && $pdo instanceof PDO && $pdo->inTransaction()) {
        $pdo->rollBack();
    }
    aether_json(['ok' => false, 'error' => 'Database unavailable; unable to update blocklist.'], 503);
}
