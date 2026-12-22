<?php
/**
 * AETHER // GET /api/authorities.php
 * Returns real public CERT / Cybercrime reporting authority contacts matched
 * to a requested country code (plus GLOBAL fallback like APWG).
 */

declare(strict_types=1);

require_once __DIR__ . '/../config/db.php';

aether_apply_cors('GET, OPTIONS');
if (strtoupper($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET') {
    aether_json(['ok' => false, 'error' => 'Method not allowed.'], 405);
}

$cc = strtoupper(trim((string) ($_GET['country'] ?? '')));
if (!preg_match('/^[A-Z]{2}$/', $cc)) {
    $cc = aether_country_code();
}

$fallbackList = [
    ['country_code' => 'IN', 'agency_name' => 'CERT-In', 'portal_url' => 'https://www.cert-in.org.in/', 'contact_email' => 'incident@cert-in.org.in', 'helpline' => '1930', 'focus' => 'Phishing & incident reporting'],
    ['country_code' => 'US', 'agency_name' => 'CISA Report', 'portal_url' => 'https://www.cisa.gov/report', 'contact_email' => 'report@cisa.gov', 'helpline' => '', 'focus' => 'Phishing & malware'],
    ['country_code' => 'GLOBAL', 'agency_name' => 'APWG Phishing Report', 'portal_url' => 'https://apwg.org/reportphishing/', 'contact_email' => 'reportphishing@apwg.org', 'helpline' => '', 'focus' => 'Global phishing forwarding'],
];

try {
    $pdo = aether_db();
    $all = $pdo->query('SELECT `country_code`, `agency_name`, `portal_url`, `contact_email`, `helpline`, `focus` FROM `authorities` ORDER BY `country_code` ASC, `id` ASC')->fetchAll();
    $matched = array_values(array_filter($all, fn($r) => $r['country_code'] === $cc || $r['country_code'] === 'GLOBAL'));
    if (empty($matched)) {
        $matched = $all;
    }
    aether_json(['ok' => true, 'country' => $cc, 'matched' => $matched, 'all' => $all]);
} catch (Throwable $e) {
    aether_json(['ok' => true, 'country' => $cc, 'matched' => $fallbackList, 'all' => $fallbackList, 'fallback' => true]);
}
