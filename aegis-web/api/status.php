<?php
/**
 * AegisAI Suite — POST /api/status.php
 * Updates an incident's triage status and optional analyst notes, appending
 * an audit entry in incident_events.
 */

declare(strict_types=1);

require_once __DIR__ . '/../config/cors.php';

aegis_apply_cors('POST, OPTIONS');
aegis_require_method(['POST']);
aegis_rate_limit('status', 60, 60);

$body = aegis_read_json_body(16384);

$publicId = strtoupper(trim((string) ($body['public_id'] ?? '')));
$status   = strtolower(trim((string) ($body['status'] ?? '')));
$notes    = isset($body['notes']) && is_string($body['notes']) ? trim($body['notes']) : null;

$allowedStatuses = ['open', 'quarantined', 'confirmed_phish', 'false_positive', 'resolved'];

if (!preg_match('/^[A-Z0-9]{8,12}$/', $publicId)) {
    aegis_json_response([
        'ok'    => false,
        'error' => 'Invalid incident public_id.',
    ], 400);
}

if (!in_array($status, $allowedStatuses, true)) {
    aegis_json_response([
        'ok'    => false,
        'error' => 'Invalid status. Allowed: ' . implode(', ', $allowedStatuses),
    ], 400);
}

if ($notes !== null && mb_strlen($notes, 'UTF-8') > 2000) {
    aegis_json_response([
        'ok'    => false,
        'error' => 'Analyst notes exceed 2,000 characters.',
    ], 400);
}

try {
    $pdo = aegis_db();
    $pdo->beginTransaction();

    $find = $pdo->prepare('SELECT `id`, `status` FROM `scans_incidents` WHERE `public_id` = :public_id LIMIT 1');
    $find->execute([':public_id' => $publicId]);
    $row = $find->fetch();

    if (!$row) {
        $pdo->rollBack();
        aegis_json_response([
            'ok'    => false,
            'error' => 'Incident not found.',
        ], 404);
    }

    $incidentId = (int) $row['id'];
    $prevStatus = (string) $row['status'];

    if ($notes !== null) {
        $upd = $pdo->prepare(
            'UPDATE `scans_incidents` SET `status` = :status, `notes` = :notes WHERE `id` = :id'
        );
        $upd->execute([
            ':status' => $status,
            ':notes'  => $notes,
            ':id'     => $incidentId,
        ]);
    } else {
        $upd = $pdo->prepare(
            'UPDATE `scans_incidents` SET `status` = :status WHERE `id` = :id'
        );
        $upd->execute([
            ':status' => $status,
            ':id'     => $incidentId,
        ]);
    }

    $evt = $pdo->prepare(
        'INSERT INTO `incident_events` (`incident_id`, `actor_type`, `action`, `meta_json`)
         VALUES (:incident_id, :actor_type, :action, :meta_json)'
    );
    $evt->execute([
        ':incident_id' => $incidentId,
        ':actor_type'  => 'analyst',
        ':action'      => 'status_updated',
        ':meta_json'   => json_encode([
            'from'        => $prevStatus,
            'to'          => $status,
            'notes_added' => $notes !== null && $notes !== '',
        ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
    ]);

    $pdo->commit();

    aegis_json_response([
        'ok'        => true,
        'public_id' => $publicId,
        'status'    => $status,
        'notes'     => $notes,
    ]);
} catch (Throwable $e) {
    if (isset($pdo) && $pdo instanceof PDO && $pdo->inTransaction()) {
        $pdo->rollBack();
    }
    aegis_json_response([
        'ok'    => false,
        'error' => 'Failed to update incident status.',
    ], 503);
}
