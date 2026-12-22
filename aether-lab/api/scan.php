<?php
/**
 * AETHER // POST /api/scan.php
 * Accepts multipart/form-data (text/url + optional image screenshot/QR) OR JSON.
 * Validates MIME type & size (max 4 MB), runs Gemini -> Groq -> OpenRouter ->
 * deterministic heuristics chain, and persists redacted telemetry + IOC hash.
 */

declare(strict_types=1);

require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../lib/ai_analyzer.php';

aether_apply_cors('POST, OPTIONS');
if (strtoupper($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    aether_json(['ok' => false, 'error' => 'Method not allowed.'], 405);
}
aether_rate_limit('aether_scan', 60, 60);

$currentUser = aether_current_user();
$quota = aether_guest_quota();

$contentType = strtolower((string) ($_SERVER['CONTENT_TYPE'] ?? ''));
$input = '';
$source = 'web';
$imageMeta = null;

if (str_contains($contentType, 'application/json')) {
    $raw = file_get_contents('php://input', false, null, 0, 65537);
    if ($raw !== false && strlen($raw) > 65536) {
        aether_json(['ok' => false, 'error' => 'JSON payload too large.'], 413);
    }
    $body = is_string($raw) && $raw !== '' ? json_decode($raw, true) : [];
    if (!is_array($body)) {
        aether_json(['ok' => false, 'error' => 'Invalid JSON body.'], 400);
    }
    $input = trim((string) ($body['input'] ?? ''));
    $source = strtolower(trim((string) ($body['source'] ?? 'web')));
} else {
    $input = trim((string) ($_POST['input'] ?? ''));
    $source = strtolower(trim((string) ($_POST['source'] ?? 'web')));

    if (isset($_FILES['image']) && is_array($_FILES['image']) && ($_FILES['image']['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE) {
        $file = $_FILES['image'];
        if (($file['error'] ?? UPLOAD_ERR_OK) !== UPLOAD_ERR_OK) {
            aether_json(['ok' => false, 'error' => 'Image upload failed (error code ' . (int) $file['error'] . ').'], 400);
        }
        $maxBytes = 4 * 1024 * 1024; // 4 MB cap
        $size = (int) ($file['size'] ?? 0);
        if ($size <= 0 || $size > $maxBytes) {
            aether_json(['ok' => false, 'error' => 'Image must be between 1 byte and 4 MB.'], 400);
        }

        $tmpPath = (string) ($file['tmp_name'] ?? '');
        $finfo = new finfo(FILEINFO_MIME_TYPE);
        $mime = (string) $finfo->file($tmpPath);
        $allowedMimes = ['image/png', 'image/jpeg', 'image/webp'];
        if (!in_array($mime, $allowedMimes, true)) {
            aether_json(['ok' => false, 'error' => 'Unsupported image format. Allowed: PNG, JPEG, WEBP.'], 400);
        }

        $bytes = file_get_contents($tmpPath);
        if (!is_string($bytes) || $bytes === '') {
            aether_json(['ok' => false, 'error' => 'Unable to read uploaded image bytes.'], 400);
        }

        $safeName = preg_replace('/[^a-zA-Z0-9._-]/', '_', basename((string) ($file['name'] ?? 'upload.png')));
        $ext = match ($mime) {
            'image/jpeg' => 'jpg',
            'image/webp' => 'webp',
            default      => 'png',
        };
        $evidenceDir = dirname(__DIR__) . '/public/uploads/evidence';
        if (!is_dir($evidenceDir)) {
            @mkdir($evidenceDir, 0755, true);
        }
        $storedFilename = 'ev_' . date('Ymd_His') . '_' . bin2hex(random_bytes(4)) . '.' . $ext;
        $savedPath = $evidenceDir . '/' . $storedFilename;
        $publicUrl = null;
        if (@file_put_contents($savedPath, $bytes) !== false) {
            $publicUrl = 'uploads/evidence/' . $storedFilename;
        }
        $imageMeta = [
            'present'       => true,
            'original_name' => substr((string) $safeName, 0, 120),
            'mime'          => $mime,
            'size'          => $size,
            'sha256'        => hash('sha256', $bytes),
            'preview_url'   => $publicUrl,
            'base64'        => base64_encode($bytes),
        ];
    }
}

$allowedSources = ['web', 'extension', 'context_menu', 'simulator'];
if (!in_array($source, $allowedSources, true)) {
    $source = 'web';
}

// Enforce 5 quick guest scans on the web workbench before prompting registration
if ($source === 'web' && !$quota['is_authenticated'] && $quota['remaining'] <= 0) {
    aether_json([
        'ok'                   => false,
        'require_registration' => true,
        'quota'                => $quota,
        'error'                => 'You have used your 5 free quick scans. Register for free to unlock unlimited AI scans, saved history, authority dispatch, and live attack alerts.',
    ], 403);
}

if ($input === '' && $imageMeta === null) {
    aether_json(['ok' => false, 'error' => 'Provide a URL/message text and/or upload a screenshot image.'], 400);
}
if (mb_strlen($input, 'UTF-8') > 12000) {
    aether_json(['ok' => false, 'error' => 'Input exceeds 12,000 character limit.'], 400);
}

$inputType = 'text';
if ($imageMeta !== null && $input !== '') {
    $inputType = 'combined';
} elseif ($imageMeta !== null) {
    $inputType = 'image';
} elseif (preg_match('#^https?://#i', $input)) {
    $inputType = 'url';
}

$pdo = null;
try {
    $pdo = aether_db();
} catch (Throwable $e) {
    $pdo = null;
}

$result = aether_analyze_threat($input, $imageMeta, $pdo);
$publicId = aether_public_id('AET');
$country = aether_country_code();
$attackType = aether_classify_attack_type((string) $result['domain'], $input);
$persisted = false;
$scanId = null;

// Increment guest quick-scan quota after successful analysis
if ($source === 'web' && !$quota['is_authenticated']) {
    $quota = aether_increment_guest_scans();
}

// Strip base64 bytes before storing metadata in DB
$storedImageMeta = null;
if ($imageMeta !== null) {
    $storedImageMeta = [
        'original_name' => $imageMeta['original_name'],
        'mime'          => $imageMeta['mime'],
        'size'          => $imageMeta['size'],
        'sha256'        => $imageMeta['sha256'],
        'preview_url'   => $imageMeta['preview_url'] ?? null,
    ];
}

if ($pdo instanceof PDO) {
    try {
        $stmt = $pdo->prepare(
            'INSERT INTO `scans`
              (`public_id`, `user_id`, `source`, `input_type`, `attack_type`, `domain`, `ioc_hash`, `similarity_key`,
               `redacted_preview`, `image_meta_json`, `score`, `verdict`, `provider_used`,
               `is_fallback`, `signals_json`, `recommended_action`, `country_code`, `status`)
             VALUES
              (:public_id, :user_id, :source, :input_type, :attack_type, :domain, :ioc_hash, :similarity_key,
               :redacted_preview, :image_meta_json, :score, :verdict, :provider_used,
               :is_fallback, :signals_json, :recommended_action, :country_code, :status)'
        );
        $initialStatus = ($result['verdict'] === 'MALICIOUS' && $source === 'extension') ? 'blocked' : 'open';
        $stmt->execute([
            ':public_id'          => $publicId,
            ':user_id'            => $currentUser ? $currentUser['id'] : null,
            ':source'             => $source,
            ':input_type'         => $inputType,
            ':attack_type'        => $attackType,
            ':domain'             => $result['domain'] !== '' ? $result['domain'] : null,
            ':ioc_hash'           => $result['ioc_hash'],
            ':similarity_key'     => $result['similarity_key'],
            ':redacted_preview'   => $result['redacted_preview'],
            ':image_meta_json'    => $storedImageMeta ? json_encode($storedImageMeta) : null,
            ':score'              => $result['score'],
            ':verdict'            => $result['verdict'],
            ':provider_used'      => $result['provider_used'],
            ':is_fallback'        => $result['is_fallback'] ? 1 : 0,
            ':signals_json'       => json_encode($result['signals'], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
            ':recommended_action' => $result['recommended_action'],
            ':country_code'       => $country,
            ':status'             => $initialStatus,
        ]);
        $scanId = (int) $pdo->lastInsertId();

        // Publish anonymized community alert when risk score >= 70
        if ((int) $result['score'] >= 70) {
            try {
                $sev = ((int) $result['score'] >= 88) ? 'CRITICAL' : 'HIGH';
                $nStmt = $pdo->prepare(
                    'INSERT INTO `threat_notifications`
                      (`scan_public_id`, `country_code`, `attack_type`, `domain`, `severity`, `score`, `title`, `summary`)
                     VALUES (:pid, :cc, :atype, :dom, :sev, :score, :title, :summary)'
                );
                $domLabel = $result['domain'] !== '' ? $result['domain'] : 'suspicious snippet';
                $nStmt->execute([
                    ':pid'     => $publicId,
                    ':cc'      => $country,
                    ':atype'   => $attackType,
                    ':dom'     => $result['domain'] !== '' ? $result['domain'] : null,
                    ':sev'     => $sev,
                    ':score'   => $result['score'],
                    ':title'   => ucfirst($attackType) . ' Alert (' . $country . ')',
                    ':summary' => mb_substr('High-risk ' . $attackType . ' targeting ' . $domLabel . ' (score ' . $result['score'] . '/100).', 0, 270, 'UTF-8'),
                ]);
            } catch (Throwable $ignore) {
                // Non-fatal if upgrade_v2.sql has not been imported yet
            }
        }

        $auditStmt = $pdo->prepare(
            'INSERT INTO `audit_logs` (`actor`, `action`, `target_ref`, `encrypted_detail`, `entry_hash`)
             VALUES (:actor, :action, :target_ref, :enc, :hash)'
        );
        $detailJson = json_encode(['score' => $result['score'], 'verdict' => $result['verdict'], 'provider' => $result['provider_used'], 'attack_type' => $attackType]);
        $auditStmt->execute([
            ':actor'      => $currentUser ? $currentUser['email'] : $source,
            ':action'     => 'scan_completed',
            ':target_ref' => $publicId,
            ':enc'        => aether_encrypt((string) $detailJson),
            ':hash'       => hash('sha256', $publicId . '|' . $result['ioc_hash'] . '|' . time()),
        ]);

        $persisted = true;
    } catch (Throwable $e) {
        $persisted = false;
    }
}

aether_json([
    'ok'        => true,
    'persisted' => $persisted,
    'quota'     => $quota,
    'scan'      => [
        'id'                 => $scanId,
        'public_id'          => $publicId,
        'source'             => $source,
        'input_type'         => $inputType,
        'attack_type'        => $attackType,
        'domain'             => $result['domain'],
        'ioc_hash'           => $result['ioc_hash'],
        'similarity_key'     => $result['similarity_key'],
        'redacted_preview'   => $result['redacted_preview'],
        'image_meta'         => $storedImageMeta,
        'score'              => $result['score'],
        'verdict'            => $result['verdict'],
        'provider_used'      => $result['provider_used'],
        'is_fallback'        => (bool) $result['is_fallback'],
        'signals'            => $result['signals'],
        'recommended_action' => $result['recommended_action'],
        'country_code'       => $country,
    ],
], $persisted ? 201 : 200);
