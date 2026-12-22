<?php
/**
 * AegisAI Suite — GET /api/incidents.php
 * Lists, filters, and searches incidents along with aggregate KPI telemetry.
 */

declare(strict_types=1);

require_once __DIR__ . '/../config/cors.php';
require_once __DIR__ . '/../lib/scorer.php';

aegis_apply_cors('GET, OPTIONS');
aegis_require_method(['GET']);
aegis_rate_limit('incidents', 120, 60);

$track  = strtolower(trim((string) ($_GET['track'] ?? '')));
$level  = strtoupper(trim((string) ($_GET['level'] ?? '')));
$status = strtolower(trim((string) ($_GET['status'] ?? '')));
$query  = trim((string) ($_GET['q'] ?? ''));
$limit  = isset($_GET['limit']) ? max(1, min(200, (int) $_GET['limit'])) : 50;

$where = [];
$params = [];

if ($track !== '' && in_array($track, AEGIS_TRACKS, true)) {
    $where[] = '`track` = :track';
    $params[':track'] = $track;
}

$allowedLevels = ['LOW RISK', 'MODERATE', 'HIGH RISK'];
if ($level !== '' && in_array($level, $allowedLevels, true)) {
    $where[] = '`level` = :level';
    $params[':level'] = $level;
}

$allowedStatuses = ['open', 'quarantined', 'confirmed_phish', 'false_positive', 'resolved'];
if ($status !== '' && in_array($status, $allowedStatuses, true)) {
    $where[] = '`status` = :status';
    $params[':status'] = $status;
}

if ($query !== '') {
    $where[] = '(`public_id` LIKE :q1 OR `input_preview` LIKE :q2 OR `notes` LIKE :q3)';
    $like = '%' . $query . '%';
    $params[':q1'] = $like;
    $params[':q2'] = $like;
    $params[':q3'] = $like;
}

$whereSql = $where ? 'WHERE ' . implode(' AND ', $where) : '';

try {
    $pdo = aegis_db();

    $sql = "SELECT `id`, `public_id`, `track`, `source`, `input_hash`, `input_preview`,
                   `score`, `level`, `status`, `signals_json`, `notes`, `created_at`
            FROM `scans_incidents`
            {$whereSql}
            ORDER BY `created_at` DESC, `id` DESC
            LIMIT :lim";

    $stmt = $pdo->prepare($sql);
    foreach ($params as $key => $val) {
        $stmt->bindValue($key, $val, PDO::PARAM_STR);
    }
    $stmt->bindValue(':lim', $limit, PDO::PARAM_INT);
    $stmt->execute();

    $items = [];
    foreach ($stmt->fetchAll() as $row) {
        $decodedSignals = json_decode((string) $row['signals_json'], true);
        $items[] = [
            'id'            => (int) $row['id'],
            'public_id'     => (string) $row['public_id'],
            'track'         => (string) $row['track'],
            'source'        => (string) $row['source'],
            'input_hash'    => (string) $row['input_hash'],
            'input_preview' => (string) ($row['input_preview'] ?? ''),
            'score'         => (int) $row['score'],
            'level'         => (string) $row['level'],
            'status'        => (string) $row['status'],
            'signals'       => is_array($decodedSignals) ? $decodedSignals : [],
            'notes'         => (string) ($row['notes'] ?? ''),
            'created_at'    => (string) $row['created_at'],
        ];
    }

    // Aggregate KPIs across full ledger
    $kpiRow = $pdo->query(
        "SELECT
           COUNT(*) AS total,
           COALESCE(AVG(`score`), 0) AS avg_score,
           SUM(CASE WHEN `level` = 'HIGH RISK' THEN 1 ELSE 0 END) AS high_risk,
           SUM(CASE WHEN `status` = 'quarantined' THEN 1 ELSE 0 END) AS quarantined,
           SUM(CASE WHEN `status` = 'open' THEN 1 ELSE 0 END) AS open_count,
           SUM(CASE WHEN `status` = 'confirmed_phish' THEN 1 ELSE 0 END) AS confirmed_phish,
           SUM(CASE WHEN `status` = 'resolved' THEN 1 ELSE 0 END) AS resolved_count
         FROM `scans_incidents`"
    )->fetch() ?: [];

    $byTrack = array_fill_keys(AEGIS_TRACKS, 0);
    $trackStmt = $pdo->query('SELECT `track`, COUNT(*) AS cnt FROM `scans_incidents` GROUP BY `track`');
    foreach ($trackStmt->fetchAll() as $tRow) {
        $tKey = (string) $tRow['track'];
        if (array_key_exists($tKey, $byTrack)) {
            $byTrack[$tKey] = (int) $tRow['cnt'];
        }
    }

    $byLevel = ['LOW RISK' => 0, 'MODERATE' => 0, 'HIGH RISK' => 0];
    $levelStmt = $pdo->query('SELECT `level`, COUNT(*) AS cnt FROM `scans_incidents` GROUP BY `level`');
    foreach ($levelStmt->fetchAll() as $lRow) {
        $lKey = (string) $lRow['level'];
        if (array_key_exists($lKey, $byLevel)) {
            $byLevel[$lKey] = (int) $lRow['cnt'];
        }
    }

    aegis_json_response([
        'ok'    => true,
        'items' => $items,
        'kpis'  => [
            'total'           => (int) ($kpiRow['total'] ?? 0),
            'avg_score'       => round((float) ($kpiRow['avg_score'] ?? 0), 1),
            'high_risk'       => (int) ($kpiRow['high_risk'] ?? 0),
            'quarantined'     => (int) ($kpiRow['quarantined'] ?? 0),
            'open_count'      => (int) ($kpiRow['open_count'] ?? 0),
            'confirmed_phish' => (int) ($kpiRow['confirmed_phish'] ?? 0),
            'resolved_count'  => (int) ($kpiRow['resolved_count'] ?? 0),
            'by_track'        => $byTrack,
            'by_level'        => $byLevel,
        ],
    ]);
} catch (Throwable $e) {
    aegis_json_response([
        'ok'    => false,
        'error' => 'Unable to query incidents database. Confirm schema.sql is imported and MySQL is running.',
        'items' => [],
        'kpis'  => [
            'total' => 0, 'avg_score' => 0, 'high_risk' => 0,
            'quarantined' => 0, 'open_count' => 0, 'confirmed_phish' => 0,
            'resolved_count' => 0,
            'by_track' => array_fill_keys(AEGIS_TRACKS, 0),
            'by_level' => ['LOW RISK' => 0, 'MODERATE' => 0, 'HIGH RISK' => 0],
        ],
    ], 503);
}
