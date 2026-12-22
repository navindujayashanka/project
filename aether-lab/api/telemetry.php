<?php
/**
 * AETHER // GET /api/telemetry.php
 * Returns KPI aggregates, coarse country coordinates for the World Map,
 * campaign similarity clusters, and (when admin authenticated) incidents &
 * AES-256-GCM decrypted audit trail entries.
 */

declare(strict_types=1);

require_once __DIR__ . '/../config/db.php';

aether_apply_cors('GET, OPTIONS');
if (strtoupper($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET') {
    aether_json(['ok' => false, 'error' => 'Method not allowed.'], 405);
}
aether_rate_limit('aether_telemetry', 90, 60);

aether_start_session();
$isAdmin = !empty($_SESSION['aether_user_id']);

// Coarse country-level coordinates (NEVER claims street-level home GPS)
$countryCoords = [
    'US' => ['name' => 'United States', 'lat' => 39.8, 'lon' => -98.5],
    'DE' => ['name' => 'Germany',       'lat' => 51.1, 'lon' => 10.4],
    'IN' => ['name' => 'India',         'lat' => 22.6, 'lon' => 78.9],
    'GB' => ['name' => 'United Kingdom','lat' => 54.0, 'lon' => -2.0],
    'SG' => ['name' => 'Singapore',     'lat' => 1.35, 'lon' => 103.8],
    'BR' => ['name' => 'Brazil',        'lat' => -14.2,'lon' => -51.9],
    'FR' => ['name' => 'France',        'lat' => 46.2, 'lon' => 2.2],
    'JP' => ['name' => 'Japan',         'lat' => 36.2, 'lon' => 138.2],
    'AU' => ['name' => 'Australia',     'lat' => -25.2,'lon' => 133.7],
    'CA' => ['name' => 'Canada',        'lat' => 56.1, 'lon' => -106.3],
    'NL' => ['name' => 'Netherlands',   'lat' => 52.1, 'lon' => 5.3],
    'UN' => ['name' => 'Unknown Region','lat' => 10.0, 'lon' => 0.0],
];

try {
    $pdo = aether_db();

    $kpi = $pdo->query(
        "SELECT
           COUNT(*) AS total_scans,
           SUM(CASE WHEN `verdict` = 'MALICIOUS' THEN 1 ELSE 0 END) AS malicious,
           SUM(CASE WHEN `status` = 'blocked' THEN 1 ELSE 0 END) AS blocked_scans,
           SUM(CASE WHEN `status` = 'reported' THEN 1 ELSE 0 END) AS reported_scans,
           COALESCE(AVG(`score`), 0) AS avg_score
         FROM `scans`"
    )->fetch() ?: [];

    $blockedCount = (int) ($pdo->query('SELECT COUNT(*) FROM `blocked_domains` WHERE `active` = 1')->fetchColumn() ?: 0);
    $reportCount  = (int) ($pdo->query('SELECT COUNT(*) FROM `authority_reports`')->fetchColumn() ?: 0);

    // Verdict breakdown for Donut Chart
    $verdictCounts = ['SAFE' => 0, 'SUSPICIOUS' => 0, 'MALICIOUS' => 0];
    foreach ($pdo->query('SELECT `verdict`, COUNT(*) AS c FROM `scans` GROUP BY `verdict`')->fetchAll() as $vr) {
        $vk = strtoupper((string) $vr['verdict']);
        if (array_key_exists($vk, $verdictCounts)) {
            $verdictCounts[$vk] = (int) $vr['c'];
        }
    }

    // Attack type breakdown for Bar Chart (gracefully handles missing v1 column)
    $attackTypes = [];
    try {
        foreach ($pdo->query('SELECT `attack_type`, COUNT(*) AS c FROM `scans` GROUP BY `attack_type` ORDER BY c DESC LIMIT 6')->fetchAll() as $ar) {
            $attackTypes[] = ['type' => (string) $ar['attack_type'], 'count' => (int) $ar['c']];
        }
    } catch (Throwable $ignore) {
        $attackTypes = [['type' => 'phishing', 'count' => (int) ($kpi['total_scans'] ?? 0)]];
    }

    // Recent score trend for glowing Area/Line Chart (like Scan History)
    $trendRows = array_reverse($pdo->query(
        'SELECT `public_id`, `score`, `verdict`, `created_at`
         FROM `scans`
         ORDER BY `id` DESC
         LIMIT 10'
    )->fetchAll());
    $scoreTrend = [];
    foreach ($trendRows as $idx => $tr) {
        $scoreTrend[] = [
            'label'      => sprintf('%02d', $idx + 1),
            'public_id'  => $tr['public_id'],
            'score'      => (int) $tr['score'],
            'verdict'    => $tr['verdict'],
            'created_at' => $tr['created_at'],
        ];
    }

    // Geo country aggregates with latest attack time & breakout details
    $geoRows = $pdo->query(
        "SELECT `country_code`, COUNT(*) AS total,
                SUM(CASE WHEN `verdict` = 'MALICIOUS' THEN 1 ELSE 0 END) AS malicious,
                SUM(CASE WHEN `status` = 'blocked' THEN 1 ELSE 0 END) AS blocked,
                MAX(`created_at`) AS latest_attack_at,
                MAX(`score`) AS peak_score
         FROM `scans`
         GROUP BY `country_code`
         ORDER BY total DESC"
    )->fetchAll();

    $recentByCountry = [];
    $rStmt = $pdo->query(
        "SELECT `public_id`, `country_code`, `domain`, `similarity_key`, `score`, `verdict`, `status`, `image_meta_json`, `created_at`
         FROM `scans`
         ORDER BY `created_at` DESC, `id` DESC
         LIMIT 60"
    );
    foreach ($rStmt->fetchAll() as $rc) {
        $ccKey = strtoupper((string) $rc['country_code']);
        if (!isset($recentByCountry[$ccKey])) {
            $recentByCountry[$ccKey] = [];
        }
        if (count($recentByCountry[$ccKey]) < 5) {
            $imgMeta = !empty($rc['image_meta_json']) ? json_decode((string) $rc['image_meta_json'], true) : null;
            $recentByCountry[$ccKey][] = [
                'public_id'      => $rc['public_id'],
                'domain'         => $rc['domain'] ?? 'message snippet',
                'similarity_key' => $rc['similarity_key'],
                'score'          => (int) $rc['score'],
                'verdict'        => $rc['verdict'],
                'status'         => $rc['status'],
                'preview_url'    => is_array($imgMeta) ? ($imgMeta['preview_url'] ?? null) : null,
                'created_at'     => $rc['created_at'],
            ];
        }
    }

    $mapPoints = [];
    foreach ($geoRows as $g) {
        $cc = strtoupper((string) $g['country_code']);
        $coord = $countryCoords[$cc] ?? $countryCoords['UN'];
        $recents = $recentByCountry[$cc] ?? [];
        $topCluster = !empty($recents) ? $recents[0]['similarity_key'] : 'CLU-GEN';
        $mapPoints[] = [
            'country'          => $cc,
            'name'             => $coord['name'],
            'lat'              => $coord['lat'],
            'lon'              => $coord['lon'],
            'total'            => (int) $g['total'],
            'malicious'        => (int) $g['malicious'],
            'blocked'          => (int) $g['blocked'],
            'peak_score'       => (int) ($g['peak_score'] ?? 0),
            'latest_attack_at' => (string) ($g['latest_attack_at'] ?? ''),
            'top_cluster'      => $topCluster,
            'recent_incidents' => $recents,
        ];
    }

    // Similarity clusters
    $clusters = $pdo->query(
        "SELECT `similarity_key`, COUNT(*) AS count,
                MAX(`score`) AS peak_score,
                GROUP_CONCAT(DISTINCT `domain` SEPARATOR ', ') AS domains
         FROM `scans`
         GROUP BY `similarity_key`
         ORDER BY count DESC, peak_score DESC
         LIMIT 10"
    )->fetchAll();

    $payload = [
        'ok'             => true,
        'authenticated'  => $isAdmin,
        'kpis'           => [
            'total_scans'    => (int) ($kpi['total_scans'] ?? 0),
            'malicious'      => (int) ($kpi['malicious'] ?? 0),
            'blocked_domains'=> $blockedCount,
            'authority_reports' => $reportCount,
            'avg_score'      => round((float) ($kpi['avg_score'] ?? 0), 1),
        ],
        'map_points'     => $mapPoints,
        'clusters'       => $clusters,
        'verdict_counts' => $verdictCounts,
        'attack_types'   => $attackTypes,
        'score_trend'    => $scoreTrend,
    ];

    if ($isAdmin) {
        $statusFilter = strtolower(trim((string) ($_GET['status'] ?? '')));
        $allowed = ['open', 'blocked', 'reported', 'false_positive', 'resolved'];
        if ($statusFilter !== '' && in_array($statusFilter, $allowed, true)) {
            $incStmt = $pdo->prepare(
                'SELECT `public_id`, `source`, `input_type`, `domain`, `ioc_hash`, `similarity_key`,
                        `redacted_preview`, `score`, `verdict`, `provider_used`, `is_fallback`,
                        `country_code`, `status`, `encrypted_notes`, `created_at`
                 FROM `scans`
                 WHERE `status` = :st
                 ORDER BY `created_at` DESC, `id` DESC
                 LIMIT 100'
            );
            $incStmt->execute([':st' => $statusFilter]);
        } else {
            $incStmt = $pdo->query(
                'SELECT `public_id`, `source`, `input_type`, `domain`, `ioc_hash`, `similarity_key`,
                        `redacted_preview`, `score`, `verdict`, `provider_used`, `is_fallback`,
                        `country_code`, `status`, `encrypted_notes`, `created_at`
                 FROM `scans`
                 ORDER BY `created_at` DESC, `id` DESC
                 LIMIT 100'
            );
        }

        $incidents = [];
        foreach ($incStmt->fetchAll() as $row) {
            $incidents[] = [
                'public_id'        => $row['public_id'],
                'source'           => $row['source'],
                'input_type'       => $row['input_type'],
                'domain'           => $row['domain'] ?? '',
                'ioc_hash'         => $row['ioc_hash'],
                'similarity_key'   => $row['similarity_key'],
                'redacted_preview' => $row['redacted_preview'] ?? '',
                'score'            => (int) $row['score'],
                'verdict'          => $row['verdict'],
                'provider_used'    => $row['provider_used'],
                'is_fallback'      => (bool) $row['is_fallback'],
                'country_code'     => $row['country_code'],
                'status'           => $row['status'],
                'notes'            => aether_decrypt($row['encrypted_notes']),
                'created_at'       => $row['created_at'],
            ];
        }

        $auditStmt = $pdo->query(
            'SELECT `id`, `actor`, `action`, `target_ref`, `encrypted_detail`, `entry_hash`, `created_at`
             FROM `audit_logs`
             ORDER BY `id` DESC
             LIMIT 40'
        );
        $auditLogs = [];
        foreach ($auditStmt->fetchAll() as $a) {
            $auditLogs[] = [
                'id'         => (int) $a['id'],
                'actor'      => $a['actor'],
                'action'     => $a['action'],
                'target_ref' => $a['target_ref'],
                'detail'     => aether_decrypt($a['encrypted_detail']),
                'entry_hash' => $a['entry_hash'],
                'created_at' => $a['created_at'],
            ];
        }

        $payload['incidents'] = $incidents;
        $payload['audit_logs'] = $auditLogs;
        $payload['blocked_list'] = $pdo->query('SELECT `domain`, `category`, `reason`, `active`, `created_at` FROM `blocked_domains` ORDER BY `id` DESC LIMIT 50')->fetchAll();
    }

    aether_json($payload);
} catch (Throwable $e) {
    aether_json(['ok' => false, 'error' => 'Telemetry database unavailable. Import sql/schema.sql and verify MySQL.'], 503);
}
