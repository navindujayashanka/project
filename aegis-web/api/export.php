<?php
/**
 * AegisAI Suite — GET /api/export.php
 * Streaming CSV or JSON export with spreadsheet formula-injection neutralization
 * (prefixes cells starting with =, +, -, @, \t, or \r with a single quote).
 */

declare(strict_types=1);

require_once __DIR__ . '/../config/cors.php';
require_once __DIR__ . '/../lib/scorer.php';

aegis_apply_cors('GET, OPTIONS');
aegis_require_method(['GET']);
aegis_rate_limit('export', 20, 60);

$format = strtolower(trim((string) ($_GET['format'] ?? 'csv')));
if (!in_array($format, ['csv', 'json'], true)) {
    $format = 'csv';
}

$track  = strtolower(trim((string) ($_GET['track'] ?? '')));
$status = strtolower(trim((string) ($_GET['status'] ?? '')));

$where = [];
$params = [];

if ($track !== '' && in_array($track, AEGIS_TRACKS, true)) {
    $where[] = '`track` = :track';
    $params[':track'] = $track;
}
$allowedStatuses = ['open', 'quarantined', 'confirmed_phish', 'false_positive', 'resolved'];
if ($status !== '' && in_array($status, $allowedStatuses, true)) {
    $where[] = '`status` = :status';
    $params[':status'] = $status;
}

$whereSql = $where ? 'WHERE ' . implode(' AND ', $where) : '';

/**
 * Neutralize spreadsheet formula injection vectors (OWASP CSV Injection defense).
 */
function aegis_csv_safe(mixed $value): string
{
    $str = (string) ($value ?? '');
    if ($str !== '' && preg_match('/^[=+\-@\t\r]/', $str)) {
        return "'" . $str;
    }
    return $str;
}

try {
    $pdo = aegis_db();
    $sql = "SELECT `public_id`, `track`, `source`, `input_hash`, `input_preview`,
                   `score`, `level`, `status`, `notes`, `created_at`
            FROM `scans_incidents`
            {$whereSql}
            ORDER BY `created_at` DESC, `id` DESC
            LIMIT 2000";

    $stmt = $pdo->prepare($sql);
    $stmt->execute($params);

    $stamp = gmdate('Ymd-His');

    if ($format === 'json') {
        aegis_apply_security_headers();
        header('Content-Type: application/json; charset=utf-8');
        header('Content-Disposition: attachment; filename="aegis-incidents-' . $stamp . '.json"');

        $rows = $stmt->fetchAll();
        echo json_encode([
            'exported_at' => gmdate('c'),
            'poc_notice'  => 'AegisAI Suite CONNEXION 26 Stage 01 — deterministic POC export',
            'count'       => count($rows),
            'incidents'   => $rows,
        ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT);
        exit;
    }

    // Streaming CSV export
    aegis_apply_security_headers();
    header('Content-Type: text/csv; charset=utf-8');
    header('Content-Disposition: attachment; filename="aegis-incidents-' . $stamp . '.csv"');

    $out = fopen('php://output', 'w');
    if ($out === false) {
        http_response_code(500);
        exit;
    }

    // UTF-8 BOM for Excel compatibility
    fwrite($out, "\xEF\xBB\xBF");
    fputcsv($out, [
        'public_id', 'track', 'source', 'score', 'level', 'status',
        'input_hash', 'input_preview', 'notes', 'created_at',
    ]);

    while ($row = $stmt->fetch(PDO::FETCH_ASSOC)) {
        fputcsv($out, [
            aegis_csv_safe($row['public_id']),
            aegis_csv_safe($row['track']),
            aegis_csv_safe($row['source']),
            (string) $row['score'],
            aegis_csv_safe($row['level']),
            aegis_csv_safe($row['status']),
            aegis_csv_safe($row['input_hash']),
            aegis_csv_safe($row['input_preview']),
            aegis_csv_safe($row['notes']),
            aegis_csv_safe($row['created_at']),
        ]);
    }

    fclose($out);
    exit;
} catch (Throwable $e) {
    aegis_json_response([
        'ok'    => false,
        'error' => 'Unable to export incidents from database.',
    ], 503);
}
