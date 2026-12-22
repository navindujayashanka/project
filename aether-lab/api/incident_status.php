<?php
/**
 * AETHER // POST /api/incident_status.php & GET ?export=csv|json
 * CSRF-protected analyst triage updates (notes encrypted at rest with AES-256-GCM)
 * and formula-injection-safe CSV/JSON export.
 */

declare(strict_types=1);

require_once __DIR__ . '/../config/db.php';

aether_apply_cors('GET, POST, OPTIONS');
aether_start_session();

if (empty($_SESSION['aether_user_id'])) {
    aether_json(['ok' => false, 'error' => 'Admin authentication required.'], 401);
}

$method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');

if ($method === 'GET') {
    $format = strtolower(trim((string) ($_GET['export'] ?? 'csv')));
    try {
        $pdo = aether_db();
        $stmt = $pdo->query(
            'SELECT `public_id`, `source`, `input_type`, `domain`, `ioc_hash`, `similarity_key`,
                    `redacted_preview`, `score`, `verdict`, `provider_used`, `country_code`, `status`, `created_at`
             FROM `scans`
             ORDER BY `created_at` DESC
             LIMIT 2000'
        );
        $stamp = gmdate('Ymd-His');

        if ($format === 'json') {
            aether_security_headers();
            header('Content-Type: application/json; charset=utf-8');
            header('Content-Disposition: attachment; filename="aether-incidents-' . $stamp . '.json"');
            echo json_encode(['exported_at' => gmdate('c'), 'incidents' => $stmt->fetchAll()], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
            exit;
        }

        aether_security_headers();
        header('Content-Type: text/csv; charset=utf-8');
        header('Content-Disposition: attachment; filename="aether-incidents-' . $stamp . '.csv"');
        $out = fopen('php://output', 'w');
        if ($out !== false) {
            fwrite($out, "\xEF\xBB\xBF");
            fputcsv($out, ['public_id', 'source', 'input_type', 'domain', 'ioc_hash', 'similarity_key', 'redacted_preview', 'score', 'verdict', 'provider_used', 'country_code', 'status', 'created_at']);
            while ($r = $stmt->fetch(PDO::FETCH_ASSOC)) {
                fputcsv($out, array_map('aether_csv_safe', $r));
            }
            fclose($out);
        }
        exit;
    } catch (Throwable $e) {
        aether_json(['ok' => false, 'error' => 'Export failed.'], 503);
    }
}

if ($method !== 'POST') {
    aether_json(['ok' => false, 'error' => 'Method not allowed.'], 405);
}

$csrfHeader = $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '';
$raw = file_get_contents('php://input', false, null, 0, 16384);
$body = is_string($raw) && $raw !== '' ? json_decode($raw, true) : [];
if (!is_array($body)) {
    aether_json(['ok' => false, 'error' => 'Invalid JSON body.'], 400);
}

if (!aether_verify_csrf($csrfHeader !== '' ? $csrfHeader : ($body['csrf_token'] ?? ''))) {
    aether_json(['ok' => false, 'error' => 'Invalid CSRF token.'], 403);
}

$publicId = strtoupper(trim((string) ($body['public_id'] ?? '')));
$status   = strtolower(trim((string) ($body['status'] ?? '')));
$notes    = isset($body['notes']) && is_string($body['notes']) ? trim($body['notes']) : null;

$allowed = ['open', 'blocked', 'reported', 'false_positive', 'resolved'];
if (!preg_match('/^[A-Z0-9]{8,12}$/', $publicId)) {
    aether_json(['ok' => false, 'error' => 'Invalid incident public_id.'], 400);
}
if (!in_array($status, $allowed, true)) {
    aether_json(['ok' => false, 'error' => 'Invalid status value.'], 400);
}

try {
    $pdo = aether_db();
    $pdo->beginTransaction();

    if ($notes !== null) {
        $encNotes = $notes !== '' ? aether_encrypt(mb_substr($notes, 0, 2000, 'UTF-8')) : null;
        $upd = $pdo->prepare('UPDATE `scans` SET `status` = :st, `encrypted_notes` = :notes WHERE `public_id` = :pid');
        $upd->execute([':st' => $status, ':notes' => $encNotes, ':pid' => $publicId]);
    } else {
        $upd = $pdo->prepare('UPDATE `scans` SET `status` = :st WHERE `public_id` = :pid');
        $upd->execute([':st' => $status, ':pid' => $publicId]);
    }

    if ($upd->rowCount() === 0) {
        $check = $pdo->prepare('SELECT `id` FROM `scans` WHERE `public_id` = :pid LIMIT 1');
        $check->execute([':pid' => $publicId]);
        if (!$check->fetch()) {
            $pdo->rollBack();
            aether_json(['ok' => false, 'error' => 'Incident not found.'], 404);
        }
    }

    $audit = $pdo->prepare(
        'INSERT INTO `audit_logs` (`actor`, `action`, `target_ref`, `encrypted_detail`, `entry_hash`)
         VALUES (:actor, :action, :target, :enc, :hash)'
    );
    $actor = (string) ($_SESSION['aether_user_email'] ?? 'admin');
    $audit->execute([
        ':actor'  => $actor,
        ':action' => 'triage_status_updated',
        ':target' => $publicId,
        ':enc'    => aether_encrypt(json_encode(['status' => $status, 'notes_updated' => $notes !== null])),
        ':hash'   => hash('sha256', $actor . '|' . $publicId . '|' . $status . '|' . time()),
    ]);

    $pdo->commit();
    aether_json(['ok' => true, 'public_id' => $publicId, 'status' => $status]);
} catch (Throwable $e) {
    if (isset($pdo) && $pdo instanceof PDO && $pdo->inTransaction()) {
        $pdo->rollBack();
    }
    aether_json(['ok' => false, 'error' => 'Unable to update incident status.'], 503);
}
