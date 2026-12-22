<?php
/**
 * AETHER // AI Phishing Threat Lab — Offline Deterministic Heuristics Engine
 * Acts as both the primary zero-latency safety net and fallback when free AI
 * APIs hit rate limits or have no key configured.
 */

declare(strict_types=1);

require_once __DIR__ . '/../config/app.php';

function aether_redact_secrets(string $text): string
{
    $out = $text;
    $patterns = [
        '/-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/' => '[PRIVATE_KEY_REDACTED]',
        '/\b(?:sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{20,}|AQ\.[0-9A-Za-z._-]{20,}|ghp_[0-9A-Za-z]{20,}|gsk_[0-9A-Za-z]{20,})\b/' => '[API_KEY_REDACTED]',
        '/\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/' => '[JWT_REDACTED]',
        '/\b(?:\d[ -]*?){13,19}\b/' => '[NUMERIC_ID_REDACTED]',
        '/\b\d{3}-\d{2}-\d{4}\b/' => '[SSN_REDACTED]',
    ];
    foreach ($patterns as $regex => $replacement) {
        $out = (string) preg_replace($regex, $replacement, $out);
    }
    return $out;
}

function aether_similarity_key(string $domain, string $text): string
{
    $lower = strtolower($domain . ' ' . $text);
    if (preg_match('/(doc-sign|docusign|board deck|invoice|signature)/', $lower)) {
        return 'CLU-DOCSIGN-01';
    }
    if (preg_match('/(sso|revoke-session|new sign-in|mfa|token)/', $lower)) {
        return 'CLU-SSOAITM-02';
    }
    if (preg_match('/(customs|express-track|package|surcharge|delivery)/', $lower)) {
        return 'CLU-SMISHFEE-03';
    }
    if (preg_match('/(kyc|bank|suspended|otp|account locked)/', $lower)) {
        return 'CLU-KYCRENEW-04';
    }
    if (str_contains($domain, 'xn--')) {
        return 'CLU-IDNLOOK-05';
    }
    $clean = trim((string) preg_replace('/[^a-z0-9]+/', '', $lower));
    if ($clean === '') {
        return 'CLU-GEN-000000';
    }
    return 'CLU-' . strtoupper(substr(hash('sha256', substr($clean, 0, 80)), 0, 10));
}

function aether_score_to_verdict(int $score): string
{
    if ($score >= 70) {
        return 'MALICIOUS';
    }
    if ($score >= 35) {
        return 'SUSPICIOUS';
    }
    return 'SAFE';
}

/**
 * Check whether a domain matches an active row in blocked_domains.
 */
function aether_check_blocklist(string $domain, ?PDO $pdo): ?array
{
    if ($domain === '' || !$pdo instanceof PDO) {
        return null;
    }
    try {
        $stmt = $pdo->query('SELECT `domain`, `category`, `reason` FROM `blocked_domains` WHERE `active` = 1');
        foreach ($stmt->fetchAll() as $row) {
            $pat = strtolower(trim((string) $row['domain'], '.'));
            if ($pat !== '' && ($domain === $pat || str_ends_with($domain, '.' . $pat))) {
                return $row;
            }
        }
    } catch (Throwable $e) {
        return null;
    }
    return null;
}

/**
 * Deterministic URL + Text + Image-metadata scoring.
 *
 * @param array<string, mixed>|null $imageMeta
 * @return array<string, mixed>
 */
function aether_heuristic_analyze(string $rawInput, ?array $imageMeta = null, ?PDO $pdo = null): array
{
    $input = trim($rawInput);
    $lower = strtolower($input);
    $domain = aether_extract_domain($input);
    $signals = [];
    $score = 0;

    $add = function (string $label, string $severity, string $detail, int $weight) use (&$signals, &$score): void {
        $signals[] = ['label' => $label, 'severity' => $severity, 'detail' => $detail, 'weight' => $weight];
        $score += $weight;
    };

    // 1. Blocklist override
    $blockHit = aether_check_blocklist($domain, $pdo);
    if ($blockHit !== null) {
        $add('Active AETHER blocklist match', 'high', 'Matched blocked domain: ' . $blockHit['domain'] . ' (' . $blockHit['category'] . ')', 72);
    }

    // 2. URL & Domain checks
    if ($domain !== '') {
        if (str_contains($input, '@') && preg_match('#https?://[^/\s]*@#i', $input)) {
            $add('Embedded @ userinfo trick', 'high', 'Disguises the true host behind an @ delimiter.', 34);
        }
        if (str_contains($domain, 'xn--') || preg_match('/[^\x20-\x7E]/', $domain)) {
            $add('Punycode / IDN homograph', 'high', 'Encoded internationalized characters mimic legitimate brands.', 36);
        }
        if (filter_var(trim($domain, '[]'), FILTER_VALIDATE_IP)) {
            $add('Raw IP host', 'high', 'Credential portals rarely authenticate users via IP literals.', 30);
        }
        $parts = explode('.', $domain);
        $tld = end($parts);
        $riskyTlds = ['zip', 'mov', 'top', 'xyz', 'click', 'tk', 'ml', 'ga', 'cf', 'gq', 'rest', 'icu', 'info', 'cloud', 'support', 'work'];
        if (is_string($tld) && in_array($tld, $riskyTlds, true)) {
            $add('High-risk TLD (.' . $tld . ')', 'medium', 'Top-level domain frequently abused in short-lived phishing kits.', 18);
        }
        if (count($parts) >= 4 && !filter_var(trim($domain, '[]'), FILTER_VALIDATE_IP)) {
            $add('Deep subdomain chain', 'medium', 'Multiple subdomain levels obscure the registrable root.', 16);
        }
        $brandTokens = ['paypal', 'paypa1', 'microsoft', 'google', 'apple', 'amazon', 'netflix', 'aether', 'doc-sign', 'sso', 'verify', 'secure', 'login', 'wallet', 'bank', 'kyc', 'revoke'];
        $hits = array_values(array_filter($brandTokens, fn($kw) => str_contains($domain, $kw)));
        if (count($hits) >= 2 || (count($hits) === 1 && str_contains($domain, '-'))) {
            $add('Lookalike brand/auth domain', 'high', 'Suspicious tokens in host: ' . implode(', ', array_slice($hits, 0, 4)), 26);
        }
        if (preg_match('#^http://#i', $input) && !in_array($domain, ['localhost', '127.0.0.1'], true)) {
            $add('Plaintext HTTP transport', 'medium', 'Lacks TLS/HTTPS encryption.', 12);
        }
    }

    // 3. Text & LLM social-engineering lures
    $lureRules = [
        ['/(share|send|enter|confirm|verify)\s+(your\s+)?(otp|pin|cvv|passcode|password|seed phrase|recovery code)/i', 'Credential / OTP harvest request', 'high', 'Directly asks target to reveal authentication secrets.', 32],
        ['/(within\s+\d+\s*(min|hour|hr)|immediately|final notice|last warning|before \d+\s*(am|pm)|suspended|locked|frozen)/i', 'Urgency / deadline pressure', 'medium', 'Pressures target to act before verifying authenticity.', 20],
        ['/(surcharge|micro-fee|\$[0-5]\.\d{2}|customs hold|tax refund|kyc (update|pending|expired)|wire transfer)/i', 'Financial / micro-fee lure', 'high', 'Common smishing and BEC payment bait pattern.', 24],
        ['/(new sign-in detected|revoke the session|unrecognized device|board deck|pre-filled your section)/i', 'Impersonation / authority pretext', 'medium', 'Mirrors calm official IT or executive phrasing.', 20],
    ];
    foreach ($lureRules as [$regex, $label, $sev, $detail, $w]) {
        if (preg_match($regex, $input)) {
            $add($label, $sev, $detail, $w);
        }
    }

    // 4. Image-upload metadata cues (offline baseline when no vision API key)
    if (is_array($imageMeta) && !empty($imageMeta['present'])) {
        $fname = strtolower((string) ($imageMeta['original_name'] ?? ''));
        $mime = (string) ($imageMeta['mime'] ?? '');
        if (preg_match('/(login|signin|verify|qr|kyc|invoice|bank|otp|urgent|alert)/', $fname)) {
            $add('Suspicious screenshot filename cue', 'medium', 'Uploaded image name indicates a login/QR/payment lure (' . $fname . ').', 18);
        }
        $add('Image uploaded (offline metadata mode)', 'low', 'Visual inspection requires a configured Gemini vision key; file metadata (' . $mime . ') analyzed locally.', 8);
    }

    $score = max(0, min(100, $score));
    $verdict = aether_score_to_verdict($score);

    if (empty($signals)) {
        $signals[] = [
            'label'    => 'No offline threat signals matched',
            'severity' => 'safe',
            'detail'   => 'Deterministic heuristics found no obvious phishing domain or lure indicators.',
            'weight'   => 0,
        ];
    }

    $action = match ($verdict) {
        'MALICIOUS'  => 'Block this domain immediately, warn recipients, and export an authority/CERT dispatch packet.',
        'SUSPICIOUS' => 'Do not enter credentials or approve payments. Verify out-of-band using an official bookmarked portal.',
        default      => 'No urgent action required. Continue verifying unexpected requests independently.',
    };

    $redacted = aether_redact_secrets($input);
    $preview = $redacted !== ''
        ? (mb_strlen($redacted, 'UTF-8') > 260 ? mb_substr($redacted, 0, 259, 'UTF-8') . '…' : $redacted)
        : (is_array($imageMeta) && !empty($imageMeta['present']) ? '[Image Upload] ' . ($imageMeta['original_name'] ?? 'attachment') : 'Empty scan');

    return [
        'score'              => $score,
        'verdict'            => $verdict,
        'domain'             => $domain,
        'similarity_key'     => aether_similarity_key($domain, $input),
        'redacted_preview'   => $preview,
        'ioc_hash'           => hash('sha256', ($domain !== '' ? $domain . '|' : '') . ($redacted !== '' ? $redacted : json_encode($imageMeta))),
        'signals'            => $signals,
        'recommended_action' => $action,
        'provider_used'      => 'heuristics-offline',
        'is_fallback'        => true,
    ];
}
