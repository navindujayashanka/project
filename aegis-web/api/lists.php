<?php
/**
 * AegisAI Suite — GET/POST /api/lists.php
 * Manages domain allowlist and blocklist patterns used by the Phishing track.
 */

declare(strict_types=1);

require_once __DIR__ . '/../config/cors.php';

aegis_apply_cors('GET, POST, OPTIONS');
aegis_require_method(['GET', 'POST']);
aegis_rate_limit('lists', 60, 60);

$method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');

try {
    $pdo = aegis_db();

    if ($method === 'GET') {
        $stmt = $pdo->query(
            'SELECT `id`, `entry_type`, `pattern`, `reason`, `created_at`
             FROM `domain_lists`
             ORDER BY `entry_type` ASC, `pattern` ASC'
        );
        $rows = $stmt->fetchAll();
        $allow = [];
        $block = [];
        foreach ($rows as $row) {
            $entry = [
                'id'         => (int) $row['id'],
                'entry_type' => (string) $row['entry_type'],
                'pattern'    => (string) $row['pattern'],
                'reason'     => (string) $row['reason'],
                'created_at' => (string) $row['created_at'],
            ];
            if ($entry['entry_type'] === 'allow') {
                $allow[] = $entry;
            } else {
                $block[] = $entry;
            }
        }

        aegis_json_response([
            'ok'    => true,
            'allow' => $allow,
            'block' => $block,
            'items' => array_merge($block, $allow),
        ]);
    }

    // POST handler: add / update / delete
    $body = aegis_read_json_body(8192);
    $action = strtolower(trim((string) ($body['action'] ?? 'add')));

    if ($action === 'delete') {
        $id = isset($body['id']) ? (int) $body['id'] : 0;
        if ($id <= 0) {
            aegis_json_response(['ok' => false, 'error' => 'Valid list entry id is required.'], 400);
        }
        $del = $pdo->prepare('DELETE FROM `domain_lists` WHERE `id` = :id');
        $del->execute([':id' => $id]);
        aegis_json_response([
            'ok'      => true,
            'deleted' => $del->rowCount() > 0,
            'id'      => $id,
        ]);
    }

    $entryType = strtolower(trim((string) ($body['entry_type'] ?? '')));
    $pattern   = strtolower(trim((string) ($body['pattern'] ?? '')));
    $reason    = trim((string) ($body['reason'] ?? 'Added via AegisAI triage workbench'));

    // Strip accidental protocol/path if analyst pasted a full URL
    if (str_contains($pattern, '://')) {
        $parsedHost = parse_url($pattern, PHP_URL_HOST);
        $pattern = is_string($parsedHost) ? strtolower($parsedHost) : $pattern;
    }
    $pattern = trim($pattern, " \t\n\r\0\x0B./");

    if (!in_array($entryType, ['allow', 'block'], true)) {
        aegis_json_response(['ok' => false, 'error' => 'entry_type must be allow or block.'], 400);
    }

    if ($pattern === '' || strlen($pattern) > 253 || !preg_match('/^[a-z0-9.-]+$/', $pattern)) {
        aegis_json_response(['ok' => false, 'error' => 'Enter a valid domain pattern (e.g. example.com).'], 400);
    }

    if (mb_strlen($reason, 'UTF-8') > 255) {
        $reason = mb_substr($reason, 0, 255, 'UTF-8');
    }

    $upsert = $pdo->prepare(
        'INSERT INTO `domain_lists` (`entry_type`, `pattern`, `reason`)
         VALUES (:entry_type, :pattern, :reason)
         ON DUPLICATE KEY UPDATE
           `entry_type` = VALUES(`entry_type`),
           `reason` = VALUES(`reason`)'
    );
    $upsert->execute([
        ':entry_type' => $entryType,
        ':pattern'    => $pattern,
        ':reason'     => $reason,
    ]);

    aegis_json_response([
        'ok'         => true,
        'entry_type' => $entryType,
        'pattern'    => $pattern,
        'reason'     => $reason,
    ], 201);
} catch (Throwable $e) {
    aegis_json_response([
        'ok'    => false,
        'error' => 'Unable to access domain lists database.',
    ], 503);
}
