<?php
/**
 * AegisAI Suite — POST /api/scan.php
 * Validates input, applies rate limiting, runs the deterministic multi-track
 * scorer, hashes secrets (never stores raw passwords or full PII), and records
 * the incident + initial audit event inside a DB transaction.
 */

declare(strict_types=1);

require_once __DIR__ . '/../config/cors.php';
require_once __DIR__ . '/../lib/scorer.php';

aegis_apply_cors('POST, OPTIONS');
aegis_require_method(['POST']);
aegis_rate_limit('scan', 90, 60);

$body = aegis_read_json_body(65536);

$track = strtolower(trim((string) ($body['track'] ?? 'phishing')));
if (!in_array($track, AEGIS_TRACKS, true)) {
    aegis_json_response([
        'ok'    => false,
        'error' => 'Invalid track. Allowed: ' . implode(', ', AEGIS_TRACKS),
    ], 400);
}

$allowedSources = ['web', 'extension', 'context_menu', 'webmail'];
$source = strtolower(trim((string) ($body['source'] ?? 'web')));
if (!in_array($source, $allowedSources, true)) {
    $source = 'web';
}

$input = isset($body['input']) && is_string($body['input']) ? trim($body['input']) : '';
$meta = is_array($body['meta'] ?? null) ? $body['meta'] : [];
$session = is_array($body['session'] ?? null) ? $body['session'] : [];

if ($track === 'password') {
    if ($input === '' && empty($meta)) {
        aegis_json_response([
            'ok'    => false,
            'error' => 'Provide zero-knowledge password metadata or input for in-memory audit.',
        ], 400);
    }
} elseif ($track === 'identity') {
    if ($input === '' && empty($session)) {
        aegis_json_response([
            'ok'    => false,
            'error' => 'Provide text to inspect or session anomaly metadata.',
        ], 400);
    }
} else {
    if ($input === '') {
        aegis_json_response([
            'ok'    => false,
            'error' => 'Input text or URL is required.',
        ], 400);
    }
}

if (mb_strlen($input, 'UTF-8') > 12000) {
    aegis_json_response([
        'ok'    => false,
        'error' => 'Input exceeds 12,000 character safety limit.',
    ], 400);
}

$pdo = null;
$dbError = null;
try {
    $pdo = aegis_db();
} catch (Throwable $e) {
    $dbError = 'Database unavailable; returning local deterministic score only.';
}

try {
    $result = aegis_score_track($track, $input, [
        'meta'    => $meta,
        'session' => $session,
        'context' => is_array($body['context'] ?? null) ? $body['context'] : [],
    ], $pdo);
} catch (Throwable $e) {
    aegis_json_response([
        'ok'    => false,
        'error' => 'Unable to process scan request.',
    ], 400);
}

// Never expose raw secrets in the API response
$publicId = aegis_generate_public_id();
$initialStatus = ($result['level'] === 'HIGH RISK' && $track === 'phishing') ? 'quarantined' : 'open';
$persisted = false;

if ($pdo instanceof PDO && !empty($body['persist'] ?? true)) {
    try {
        $pdo->beginTransaction();

        $insertIncident = $pdo->prepare(
            'INSERT INTO `scans_incidents`
               (`public_id`, `track`, `source`, `input_hash`, `input_preview`, `score`, `level`, `status`, `signals_json`, `notes`)
             VALUES
               (:public_id, :track, :source, :input_hash, :input_preview, :score, :level, :status, :signals_json, :notes)'
        );
        $insertIncident->execute([
            ':public_id'     => $publicId,
            ':track'         => $track,
            ':source'        => $source,
            ':input_hash'    => $result['input_hash'],
            ':input_preview' => $result['input_preview'],
            ':score'         => $result['score'],
            ':level'         => $result['level'],
            ':status'        => $initialStatus,
            ':signals_json'  => json_encode($result['signals'], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
            ':notes'         => null,
        ]);

        $incidentId = (int) $pdo->lastInsertId();
        $actorType = in_array($source, ['extension', 'context_menu', 'webmail'], true) ? 'extension' : 'system';

        $insertEvent = $pdo->prepare(
            'INSERT INTO `incident_events` (`incident_id`, `actor_type`, `action`, `meta_json`)
             VALUES (:incident_id, :actor_type, :action, :meta_json)'
        );
        $insertEvent->execute([
            ':incident_id' => $incidentId,
            ':actor_type'  => $actorType,
            ':action'      => 'scan_created',
            ':meta_json'   => json_encode([
                'track'  => $track,
                'source' => $source,
                'score'  => $result['score'],
                'level'  => $result['level'],
                'mode'   => $result['confidence_mode'],
            ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
        ]);

        $pdo->commit();
        $persisted = true;
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        $dbError = 'Incident scored successfully, but ledger persistence failed.';
    }
}

aegis_json_response([
    'ok'        => true,
    'persisted' => $persisted,
    'notice'    => $dbError,
    'incident'  => [
        'public_id'       => $publicId,
        'track'           => $result['track'],
        'source'          => $source,
        'input_hash'      => $result['input_hash'],
        'input_preview'   => $result['input_preview'],
        'score'           => $result['score'],
        'level'           => $result['level'],
        'status'          => $initialStatus,
        'signals'         => $result['signals'],
        'recommendations' => $result['recommendations'],
        'rephrase'        => $result['rephrase'] ?? null,
        'redacted_text'   => $result['redacted_text'] ?? null,
        'meta'            => $result['meta'] ?? null,
        'confidence_mode' => $result['confidence_mode'],
        'enrichment'      => $result['enrichment'],
    ],
], $persisted ? 201 : 200);
