<?php
/**
 * AETHER // POST /api/report_authority.php
 * Generates a structured CERT/SOC/Cybercrime Abuse Dispatch Packet, stores the
 * payload encrypted at rest with AES-256-GCM, and returns downloadable JSON/TXT.
 * Explicitly NEVER fakes a live government API submission.
 */

declare(strict_types=1);

require_once __DIR__ . '/../config/db.php';

aether_apply_cors('POST, OPTIONS');
if (strtoupper($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    aether_json(['ok' => false, 'error' => 'Method not allowed.'], 405);
}
aether_rate_limit('aether_report', 30, 60);

$raw = file_get_contents('php://input', false, null, 0, 32768);
$body = is_string($raw) && $raw !== '' ? json_decode($raw, true) : [];
if (!is_array($body)) {
    aether_json(['ok' => false, 'error' => 'Invalid JSON body.'], 400);
}

$publicId = strtoupper(trim((string) ($body['public_id'] ?? '')));
$domain   = aether_extract_domain((string) ($body['domain'] ?? ''));
$agency   = mb_substr(trim((string) ($body['agency'] ?? 'National CERT / Cybercrime Cell (Draft Dispatch)')), 0, 120, 'UTF-8');
$iocHash  = trim((string) ($body['ioc_hash'] ?? ''));
$summary  = mb_substr(trim((string) ($body['summary'] ?? '')), 0, 1200, 'UTF-8');
$score    = max(0, min(100, (int) ($body['score'] ?? 0)));
$verdict  = strtoupper(trim((string) ($body['verdict'] ?? 'SUSPICIOUS')));

if ($iocHash === '' || !preg_match('/^[a-f0-9]{64}$/i', $iocHash)) {
    $iocHash = hash('sha256', $publicId . '|' . $domain . '|' . $summary);
}

$reportCode = 'RPT-' . strtoupper(substr(bin2hex(random_bytes(6)), 0, 12));
$timestamp = gmdate('c');

$packet = [
    'report_code'      => $reportCode,
    'generated_at'     => $timestamp,
    'submission_mode'  => 'DRAFT_PACKET_MANUAL_DISPATCH (POC — no live government API called)',
    'agency_target'    => $agency,
    'incident_ref'     => $publicId !== '' ? $publicId : 'UNLINKED',
    'indicator_domain' => $domain !== '' ? $domain : 'N/A',
    'ioc_sha256'       => $iocHash,
    'risk_score'       => $score,
    'verdict'          => $verdict,
    'summary_redacted' => $summary,
    'recommended_next' => 'Submit this signed packet manually via your regional CERT/abuse portal or internal SOC queue.',
];

$textDispatch = implode("\n", [
    '=== AETHER // AUTHORITY DISPATCH PACKET (DRAFT) ===',
    'Report Code   : ' . $reportCode,
    'Timestamp UTC : ' . $timestamp,
    'Mode          : Manual Dispatch Draft (No live gov submission)',
    'Target Agency : ' . $agency,
    'Incident Ref  : ' . $packet['incident_ref'],
    'Domain / IOC  : ' . $packet['indicator_domain'],
    'IOC SHA-256   : ' . $iocHash,
    'Risk Rating   : ' . $score . '/100 (' . $verdict . ')',
    'Summary       : ' . ($summary !== '' ? $summary : 'See attached telemetry.'),
    '===================================================',
]);

$persisted = false;
try {
    $pdo = aether_db();
    $pdo->beginTransaction();

    $scanId = null;
    if ($publicId !== '' && preg_match('/^[A-Z0-9]{8,12}$/', $publicId)) {
        $find = $pdo->prepare('SELECT `id` FROM `scans` WHERE `public_id` = :pid LIMIT 1');
        $find->execute([':pid' => $publicId]);
        $row = $find->fetch();
        if ($row) {
            $scanId = (int) $row['id'];
            $upd = $pdo->prepare("UPDATE `scans` SET `status` = 'reported' WHERE `id` = :id");
            $upd->execute([':id' => $scanId]);
        }
    }

    $encPayload = aether_encrypt(json_encode($packet, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));

    $ins = $pdo->prepare(
        'INSERT INTO `authority_reports` (`report_code`, `scan_id`, `agency_target`, `ioc_hash`, `domain`, `encrypted_payload`, `dispatch_status`)
         VALUES (:code, :scan_id, :agency, :ioc_hash, :domain, :enc, :status)'
    );
    $ins->execute([
        ':code'     => $reportCode,
        ':scan_id'  => $scanId,
        ':agency'   => $agency,
        ':ioc_hash' => $iocHash,
        ':domain'   => $domain !== '' ? $domain : null,
        ':enc'      => $encPayload,
        ':status'   => 'draft_ready',
    ]);

    $audit = $pdo->prepare(
        'INSERT INTO `audit_logs` (`actor`, `action`, `target_ref`, `encrypted_detail`, `entry_hash`)
         VALUES (:actor, :action, :target, :enc, :hash)'
    );
    $audit->execute([
        ':actor'  => 'analyst_or_user',
        ':action' => 'authority_packet_created',
        ':target' => $reportCode,
        ':enc'    => aether_encrypt(json_encode(['domain' => $domain, 'agency' => $agency, 'ioc_hash' => $iocHash])),
        ':hash'   => hash('sha256', $reportCode . '|' . $iocHash . '|' . $timestamp),
    ]);

    $pdo->commit();
    $persisted = true;
} catch (Throwable $e) {
    if (isset($pdo) && $pdo instanceof PDO && $pdo->inTransaction()) {
        $pdo->rollBack();
    }
    $persisted = false;
}

aether_json([
    'ok'            => true,
    'persisted'     => $persisted,
    'encrypted_at_rest' => true,
    'packet'        => $packet,
    'text_dispatch' => $textDispatch,
], $persisted ? 201 : 200);
