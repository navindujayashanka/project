<?php
/**
 * AegisAI Suite — Strict CORS Policy
 * Brand: Swift Studios | Event: CONNEXION '26 Stage 01
 *
 * Accepts:
 *   - Same-origin requests (HTTP_ORIGIN host matches HTTP_HOST)
 *   - Explicit web origins from AEGIS_ALLOWED_ORIGINS (comma-separated)
 *   - Explicit Chrome extension IDs from AEGIS_EXTENSION_IDS (comma-separated)
 *   - Optional dev-only toggle AEGIS_CORS_DEV_ALLOW_EXTENSIONS=1 for unpacked
 *     MV3 extension demos (NEVER enable in production).
 */

declare(strict_types=1);

require_once __DIR__ . '/db.php';

function aegis_apply_cors(string $allowedMethods = 'GET, POST, OPTIONS'): void
{
    aegis_apply_security_headers();

    $origin = trim((string) ($_SERVER['HTTP_ORIGIN'] ?? ''));
    $method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');

    if ($origin !== '') {
        $allowed = aegis_is_origin_allowed($origin);

        if ($allowed['ok']) {
            header('Access-Control-Allow-Origin: ' . $origin);
            header('Vary: Origin');
            header('Access-Control-Allow-Methods: ' . $allowedMethods);
            header('Access-Control-Allow-Headers: Content-Type, X-Aegis-Source, X-Aegis-Extension-Version');
            header('Access-Control-Max-Age: 600');
            if ($allowed['mode'] !== '') {
                header('X-Aegis-CORS-Mode: ' . $allowed['mode']);
            }
        } elseif ($method === 'OPTIONS') {
            http_response_code(403);
            header('Content-Type: application/json; charset=utf-8');
            echo json_encode([
                'ok'    => false,
                'error' => 'Origin rejected by AegisAI CORS allowlist.',
            ]);
            exit;
        }
    }

    if ($method === 'OPTIONS') {
        http_response_code(204);
        exit;
    }
}

/**
 * Validate an Origin header against the strict allowlist.
 *
 * @return array{ok: bool, mode: string}
 */
function aegis_is_origin_allowed(string $origin): array
{
    // 1. Same-origin check (http/https matching current host)
    $parsedOrigin = parse_url($origin);
    $originScheme = strtolower((string) ($parsedOrigin['scheme'] ?? ''));
    $originHost   = strtolower((string) ($parsedOrigin['host'] ?? ''));
    $originPort   = isset($parsedOrigin['port']) ? (int) $parsedOrigin['port'] : null;

    $serverHostHeader = (string) ($_SERVER['HTTP_HOST'] ?? '');
    if ($serverHostHeader !== '' && ($originScheme === 'http' || $originScheme === 'https')) {
        $parsedServer = parse_url('http://' . $serverHostHeader);
        $serverHost   = strtolower((string) ($parsedServer['host'] ?? ''));
        $serverPort   = isset($parsedServer['port']) ? (int) $parsedServer['port'] : null;

        if ($originHost === $serverHost) {
            $defaultServerPort = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 443 : 80;
            $effectiveOriginPort = $originPort ?? ($originScheme === 'https' ? 443 : 80);
            $effectiveServerPort = $serverPort ?? $defaultServerPort;
            if ($effectiveOriginPort === $effectiveServerPort) {
                return ['ok' => true, 'mode' => 'same-origin'];
            }
        }
    }

    // 2. Explicit additional web origins (env or config/local.php)
    $rawOrigins = aegis_config('AEGIS_ALLOWED_ORIGINS', 'allowed_origins', '');
    if ($rawOrigins !== '') {
        foreach (explode(',', $rawOrigins) as $item) {
            $candidate = rtrim(trim($item), '/');
            if ($candidate !== '' && hash_equals($candidate, rtrim($origin, '/'))) {
                return ['ok' => true, 'mode' => 'explicit-origin'];
            }
        }
    }

    // 3. Explicit chrome-extension://<ID> allowlist
    if (preg_match('#^chrome-extension://([a-p]{32})$#', $origin, $matches)) {
        $extId = $matches[1];
        $rawIds = aegis_config('AEGIS_EXTENSION_IDS', 'extension_ids', '');
        if ($rawIds !== '') {
            foreach (explode(',', $rawIds) as $id) {
                $cleanId = strtolower(trim($id));
                if ($cleanId !== '' && hash_equals($cleanId, $extId)) {
                    return ['ok' => true, 'mode' => 'explicit-extension'];
                }
            }
        }

        // 4. Optional dev-mode unpacked extension toggle (off by default)
        $devToggle = strtolower(aegis_config('AEGIS_CORS_DEV_ALLOW_EXTENSIONS', 'cors_dev_allow_extensions', '0'));
        if (in_array($devToggle, ['1', 'true', 'yes', 'on'], true)) {
            return ['ok' => true, 'mode' => 'dev-extension-wildcard'];
        }
    }

    return ['ok' => false, 'mode' => ''];
}
