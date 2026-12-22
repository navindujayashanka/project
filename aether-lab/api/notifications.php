<?php
/**
 * AETHER // GET/POST /api/notifications.php
 * Community attack alert feed ("notify me of attacks others experienced").
 * Anonymizes reporters — exposes only attack metadata, domain, score, country & time.
 */

declare(strict_types=1);

require_once __DIR__ . '/../config/db.php';

aether_apply_cors('GET, POST, OPTIONS');
$user = aether_current_user();
$method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');

try {
    $pdo = aether_db();

    if ($method === 'POST') {
        if ($user === null) {
            aether_json(['ok' => false, 'error' => 'Sign in to mark alerts read.'], 401);
        }
        $raw = file_get_contents('php://input', false, null, 0, 8192);
        $body = is_string($raw) && $raw !== '' ? json_decode($raw, true) : [];
        $notifId = isset($body['notification_id']) ? (int) $body['notification_id'] : 0;

        if ($notifId > 0) {
            $ins = $pdo->prepare('INSERT IGNORE INTO `user_notification_reads` (`user_id`, `notification_id`) VALUES (:uid, :nid)');
            $ins->execute([':uid' => $user['id'], ':nid' => $notifId]);
        } else {
            // Mark all recent read
            $ids = $pdo->query('SELECT `id` FROM `threat_notifications` ORDER BY `id` DESC LIMIT 50')->fetchAll(PDO::FETCH_COLUMN);
            $ins = $pdo->prepare('INSERT IGNORE INTO `user_notification_reads` (`user_id`, `notification_id`) VALUES (:uid, :nid)');
            foreach ($ids as $id) {
                $ins->execute([':uid' => $user['id'], ':nid' => (int) $id]);
            }
        }
        aether_json(['ok' => true]);
    }

    // GET feed
    $rows = $pdo->query(
        'SELECT `id`, `scan_public_id`, `country_code`, `attack_type`, `domain`,
                `severity`, `score`, `title`, `summary`, `created_at`
         FROM `threat_notifications`
         ORDER BY `created_at` DESC, `id` DESC
         LIMIT 25'
    )->fetchAll();

    $readIds = [];
    if ($user !== null) {
        $rStmt = $pdo->prepare('SELECT `notification_id` FROM `user_notification_reads` WHERE `user_id` = :uid');
        $rStmt->execute([':uid' => $user['id']]);
        $readIds = array_map('intval', $rStmt->fetchAll(PDO::FETCH_COLUMN));
    }

    $unread = 0;
    $items = [];
    foreach ($rows as $row) {
        $id = (int) $row['id'];
        $isRead = in_array($id, $readIds, true);
        if (!$isRead) {
            $unread++;
        }
        $items[] = [
            'id'           => $id,
            'scan_id'      => $row['scan_public_id'],
            'country_code' => $row['country_code'],
            'attack_type'  => $row['attack_type'],
            'domain'       => $row['domain'] ?? '',
            'severity'     => $row['severity'],
            'score'        => (int) $row['score'],
            'title'        => $row['title'],
            'summary'      => $row['summary'],
            'created_at'   => $row['created_at'],
            'is_read'      => $isRead,
        ];
    }

    aether_json([
        'ok'     => true,
        'unread' => $user !== null ? $unread : count($items),
        'items'  => $items,
    ]);
} catch (Throwable $e) {
    aether_json([
        'ok'     => true,
        'unread' => 0,
        'items'  => [],
        'notice' => 'Run sql/upgrade_v2.sql to enable community threat notifications.',
    ]);
}
