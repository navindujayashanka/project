<?php
/**
 * AegisAI Suite — Deterministic Multi-Track Risk Scoring Engine
 * Brand: Swift Studios | Event: CONNEXION '26 Stage 01
 *
 * POC Notice:
 *   All 5 tracks run deterministic, explainable heuristics locally in PHP.
 *   Optional external/LLM enrichment hook is disabled unless configured via
 *   AEGIS_ENRICH_ENDPOINT (safe 3-second cURL timeout).
 *
 * Privacy Rule:
 *   Password & Identity tracks NEVER return or store raw secrets. Only a
 *   SHA-256 input_hash and redacted/metadata preview are emitted.
 */

declare(strict_types=1);

require_once __DIR__ . '/db.php';

const AEGIS_TRACKS = ['phishing', 'bullying', 'identity', 'misinfo', 'password'];

/**
 * Entry point to score any supported track.
 *
 * @param array<string, mixed> $payload
 * @return array<string, mixed>
 */
function aegis_score_track(string $track, string $input, array $payload = [], ?PDO $pdo = null): array
{
    $track = strtolower(trim($track));
    if (!in_array($track, AEGIS_TRACKS, true)) {
        throw new InvalidArgumentException('Unsupported track specified.');
    }

    $result = match ($track) {
        'phishing' => aegis_score_phishing($input, $pdo),
        'bullying' => aegis_score_bullying($input),
        'identity' => aegis_score_identity($input, is_array($payload['session'] ?? null) ? $payload['session'] : []),
        'misinfo'  => aegis_score_misinfo($input, is_array($payload['context'] ?? null) ? $payload['context'] : []),
        'password' => aegis_score_password($input, is_array($payload['meta'] ?? null) ? $payload['meta'] : []),
    };

    $result['track'] = $track;
    $result['score'] = max(0, min(100, (int) $result['score']));
    $result['level'] = aegis_score_to_level($result['score']);
    $result['confidence_mode'] = 'POC-deterministic';
    $result['enrichment'] = aegis_optional_enrich($track, $result);

    return $result;
}

function aegis_score_to_level(int $score): string
{
    if ($score >= 70) {
        return 'HIGH RISK';
    }
    if ($score >= 35) {
        return 'MODERATE';
    }
    return 'LOW RISK';
}

function aegis_truncate_preview(string $text, int $maxLen = 230): string
{
    $clean = trim((string) preg_replace('/\s+/u', ' ', $text));
    if (mb_strlen($clean, 'UTF-8') <= $maxLen) {
        return $clean;
    }
    return mb_substr($clean, 0, $maxLen - 1, 'UTF-8') . '…';
}

/**
 * Helper to append a structured signal.
 *
 * @param array<int, array<string, mixed>> $signals
 */
function aegis_add_signal(array &$signals, string $code, string $label, string $severity, string $detail, int $weight): void
{
    $signals[] = [
        'code'     => $code,
        'label'    => $label,
        'severity' => $severity,
        'detail'   => $detail,
        'weight'   => $weight,
    ];
}

// ----------------------------------------------------------------------------
// TRACK 1: Phishing Detection & Prevention
// ----------------------------------------------------------------------------

/**
 * Fetch allowlist and blocklist patterns from MySQL when available.
 *
 * @return array{allow: array<int, string>, block: array<int, string>}
 */
function aegis_load_domain_lists(?PDO $pdo): array
{
    $lists = ['allow' => [], 'block' => []];
    if (!$pdo instanceof PDO) {
        return $lists;
    }
    try {
        $stmt = $pdo->query('SELECT entry_type, pattern FROM domain_lists ORDER BY id ASC');
        foreach ($stmt->fetchAll() as $row) {
            $type = $row['entry_type'] === 'allow' ? 'allow' : 'block';
            $pattern = strtolower(trim((string) $row['pattern']));
            if ($pattern !== '') {
                $lists[$type][] = $pattern;
            }
        }
    } catch (Throwable $e) {
        // Non-fatal: continue with deterministic heuristics only
    }
    return $lists;
}

function aegis_host_matches_pattern(string $host, string $pattern): bool
{
    $host = strtolower(trim($host, '.'));
    $pattern = strtolower(trim($pattern, '.'));
    if ($host === '' || $pattern === '') {
        return false;
    }
    return $host === $pattern || str_ends_with($host, '.' . $pattern);
}

/**
 * @return array<string, mixed>
 */
function aegis_score_phishing(string $rawInput, ?PDO $pdo = null): array
{
    $input = trim($rawInput);
    $signals = [];
    $recommendations = [];
    $score = 0;

    // Extract first URL if the user pasted a full email/SMS message
    $url = '';
    if (preg_match('#https?://[^\s<>"\']+#i', $input, $m)) {
        $url = $m[0];
    } elseif (preg_match('#^(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/.*)?$#i', $input)) {
        $url = 'http://' . $input;
    }

    $lowerText = strtolower($input);
    $host = '';
    $pathAndQuery = '';
    $scheme = '';

    if ($url !== '') {
        $parts = parse_url($url);
        if (is_array($parts)) {
            $scheme = strtolower((string) ($parts['scheme'] ?? ''));
            $host = strtolower((string) ($parts['host'] ?? ''));
            $pathAndQuery = strtolower((string) (($parts['path'] ?? '') . '?' . ($parts['query'] ?? '')));
            if (isset($parts['user']) || str_contains($url, '@')) {
                aegis_add_signal($signals, 'AT_TRICK', 'Embedded @ userinfo trick', 'high', 'Attackers use @ before the real host to disguise the destination.', 35);
                $score += 35;
            }
        }
    }

    // Domain list overrides
    $lists = aegis_load_domain_lists($pdo);
    $allowMatched = false;
    $blockMatched = false;

    if ($host !== '') {
        foreach ($lists['block'] as $pattern) {
            if (aegis_host_matches_pattern($host, $pattern)) {
                aegis_add_signal($signals, 'BLOCKLIST_MATCH', 'Domain blocklist match', 'high', 'Matched local blocklist entry: ' . $pattern, 65);
                $score += 65;
                $blockMatched = true;
                break;
            }
        }
        if (!$blockMatched) {
            foreach ($lists['allow'] as $pattern) {
                if (aegis_host_matches_pattern($host, $pattern)) {
                    aegis_add_signal($signals, 'ALLOWLIST_MATCH', 'Domain allowlist match', 'safe', 'Matched trusted allowlist entry: ' . $pattern, -40);
                    $allowMatched = true;
                    break;
                }
            }
        }

        // Punycode / IDN check
        if (str_contains($host, 'xn--') || preg_match('/[^\x20-\x7E]/', $host)) {
            aegis_add_signal($signals, 'PUNYCODE_IDN', 'Punycode / IDN homograph cue', 'high', 'Domain uses internationalized encoding often leveraged for lookalike spoofs.', 35);
            $score += 35;
        }

        // Raw IP address host
        $bareHost = trim($host, '[]');
        if (filter_var($bareHost, FILTER_VALIDATE_IP)) {
            aegis_add_signal($signals, 'IP_HOST', 'Raw IP address host', 'high', 'Legitimate consumer portals rarely ask users to sign in via an IP literal.', 32);
            $score += 32;
        }

        // Risky TLD
        $riskyTlds = ['zip', 'mov', 'top', 'xyz', 'click', 'tk', 'ml', 'ga', 'cf', 'gq', 'rest', 'icu', 'work', 'support', 'buzz', 'fit'];
        $hostParts = explode('.', $host);
        $tld = end($hostParts);
        if (is_string($tld) && in_array($tld, $riskyTlds, true)) {
            aegis_add_signal($signals, 'RISKY_TLD', 'High-risk TLD (.' . $tld . ')', 'medium', 'This TLD appears disproportionately in short-lived phishing kits.', 18);
            $score += 18;
        }

        // Subdomain depth
        if (count($hostParts) >= 4 && !filter_var($bareHost, FILTER_VALIDATE_IP)) {
            aegis_add_signal($signals, 'SUBDOMAIN_DEPTH', 'Deep subdomain chain', 'medium', 'Host contains ' . (count($hostParts) - 2) . ' subdomain levels, obscuring the registrable root.', 16);
            $score += 16;
        }

        // Hyphen density & digit-for-letter brand spoofs
        $brandKeywords = ['paypal', 'paypa1', 'microsoft', 'micros0ft', 'google', 'g00gle', 'apple', 'app1e', 'amazon', 'amaz0n', 'netflix', 'github', 'sbi', 'hdfc', 'icici', 'bank', 'login', 'verify', 'secure', 'wallet', 'account'];
        $matchedBrands = [];
        foreach ($brandKeywords as $kw) {
            if (str_contains($host, $kw) && !$allowMatched) {
                $matchedBrands[] = $kw;
            }
        }
        if (count($matchedBrands) >= 2 || (count($matchedBrands) === 1 && substr_count($host, '-') >= 1)) {
            aegis_add_signal($signals, 'BRAND_SPOOF', 'Suspicious brand/auth tokens in host', 'high', 'Detected tokens: ' . implode(', ', array_slice($matchedBrands, 0, 4)), 24);
            $score += 24;
        } elseif (preg_match('/[a-z][01][a-z]|[a-z]rn[a-z]/', $host) && !$allowMatched) {
            aegis_add_signal($signals, 'HOMOGRAPH_HINT', 'Possible lookalike substitution', 'medium', 'Digit/glyph substitution pattern spotted in hostname.', 16);
            $score += 16;
        }

        // URL shorteners
        $shorteners = ['bit.ly', 'tinyurl.com', 't.co', 'rb.gy', 'is.gd', 'cutt.ly', 'goo.gl', 'shorturl.at'];
        foreach ($shorteners as $short) {
            if (aegis_host_matches_pattern($host, $short)) {
                aegis_add_signal($signals, 'URL_SHORTENER', 'Masked shortened URL', 'medium', 'Shortener hides the final destination until clicked.', 20);
                $score += 20;
                break;
            }
        }

        // Plaintext HTTP
        if ($scheme === 'http' && !$allowMatched) {
            aegis_add_signal($signals, 'INSECURE_HTTP', 'Plaintext HTTP transport', 'medium', 'No TLS/HTTPS encryption protecting credentials or session data.', 12);
            $score += 12;
        }

        // Suspicious path/query tokens
        if (preg_match('/(otp|verify|suspend|unlock|password|signin|kyc|refund|invoice|urgent|webscr)/', $pathAndQuery)) {
            aegis_add_signal($signals, 'URGENCY_PATH', 'Credential/OTP lure keywords in URL path', 'medium', 'Path or query references account verification or payment actions.', 14);
            $score += 14;
        }

        if (strlen($url) > 120) {
            aegis_add_signal($signals, 'LONG_URL', 'Unusually long URL', 'low', 'Length ' . strlen($url) . ' chars may hide malicious parameters off-screen.', 8);
            $score += 8;
        }
    }

    // Message-level urgency & social engineering cues
    $lurePatterns = [
        'URGENCY_PRESSURE' => ['/(within\s+\d+\s*(min|hour|hr)|immediately|act now|final notice|last warning|account (will be )?(suspended|locked|closed|frozen))/i', 'Urgent countdown / threat cue', 18],
        'OTP_HARVEST'      => ['/(share|send|enter|confirm)\s+(your\s+)?(otp|pin|cvv|passcode|password|recovery code)/i', 'Credential / OTP request', 28],
        'PRIZE_OR_REFUND'  => ['/(won a prize|claim your reward|tax refund|kyc (update|pending|expired)|wire transfer|gift card)/i', 'Financial lure / KYC bait', 16],
    ];
    foreach ($lurePatterns as $code => [$regex, $label, $weight]) {
        if (preg_match($regex, $lowerText)) {
            aegis_add_signal($signals, $code, $label, $weight >= 20 ? 'high' : 'medium', 'Social-engineering phrasing detected in message text.', $weight);
            $score += $weight;
        }
    }

    if ($allowMatched && !$blockMatched) {
        $score = max(0, $score - 40);
        if ($score < 15 && count($signals) === 1) {
            $recommendations[] = 'Domain matched your trusted allowlist; still confirm the exact HTTPS padlock and path before signing in.';
        }
    }

    if ($score >= 70) {
        $recommendations[] = 'Do NOT click links, enter passwords, or share OTP codes.';
        $recommendations[] = 'Quarantine this incident and verify directly using the official app or bookmarked URL.';
    } elseif ($score >= 35) {
        $recommendations[] = 'Inspect the registrable domain carefully (rightmost two labels) before interacting.';
        $recommendations[] = 'Escalate to SOC triage if the sender or urgency feels unexpected.';
    } else {
        $recommendations[] = 'No strong phishing indicators triggered by POC heuristics.';
        $recommendations[] = 'Stay cautious on unfamiliar attachments or unexpected payment requests.';
    }

    if (empty($signals)) {
        aegis_add_signal($signals, 'CLEAN_HEURISTICS', 'No phishing cues triggered', 'safe', 'Deterministic checks found no suspicious domain or lure indicators.', 0);
    }

    return [
        'score'           => $score,
        'input_hash'      => hash('sha256', $input),
        'input_preview'   => aegis_truncate_preview($input),
        'signals'         => $signals,
        'recommendations' => $recommendations,
        'meta'            => ['host' => $host, 'allowlist_hit' => $allowMatched, 'blocklist_hit' => $blockMatched],
    ];
}

// ----------------------------------------------------------------------------
// TRACK 2: Cyberbullying Detection & Online Safety
// ----------------------------------------------------------------------------

/**
 * @return array<string, mixed>
 */
function aegis_score_bullying(string $rawInput): array
{
    $input = trim($rawInput);
    $lower = strtolower($input);
    $signals = [];
    $recommendations = [];
    $score = 0;

    $rules = [
        'THREAT_ESCALATION' => ['/\b(i will find you|watch your back|hurt you|kill you|ruin your life|dox|leak your address|leak your photos)\b/i', 'Threat / escalation language', 'high', 'Potential physical, reputational, or doxxing threat detected.', 55],
        'HARASSMENT_SLUR'   => ['/\b(loser|idiot|stupid|pathetic|worthless|ugly|disgusting|freak|moron|trash|nobody likes you)\b/i', 'Direct insult / harassment', 'high', 'Demeaning personal attack language detected.', 34],
        'EXCLUSION_CUE'     => ['/\b(nobody wants you|go away|stop showing up|not invited|kick (him|her|them) out|leave the group)\b/i', 'Social exclusion cue', 'medium', 'Language attempts to isolate or ostracize someone.', 30],
        'SHAMING_PRESSURE'  => ['/\b(everyone knows|embarrassing|laughing at you|shut up|drop out|delete your account|kill yourself)\b/i', 'Public shaming / coercive pressure', 'high', 'Coercive or humiliating wording targeting a peer.', 45],
    ];

    foreach ($rules as $code => [$regex, $label, $severity, $detail, $weight]) {
        if (preg_match($regex, $lower)) {
            aegis_add_signal($signals, $code, $label, $severity, $detail, $weight);
            $score += $weight;
        }
    }

    // ALL-CAPS shouting ratio
    $lettersOnly = (string) preg_replace('/[^a-zA-Z]/', '', $input);
    if (strlen($lettersOnly) >= 12) {
        $upperCount = strlen((string) preg_replace('/[^A-Z]/', '', $lettersOnly));
        $ratio = $upperCount / strlen($lettersOnly);
        if ($ratio >= 0.7) {
            aegis_add_signal($signals, 'CAPS_AGGRESSION', 'High ALL-CAPS intensity', 'low', sprintf('%.0f%% uppercase letters may be perceived as shouting.', $ratio * 100), 12);
            $score += 12;
        }
    }

    // Repeated exclamation/question punctuation
    if (preg_match('/[!?]{3,}/', $input)) {
        aegis_add_signal($signals, 'PUNCT_INTENSITY', 'Intense repeated punctuation', 'low', 'Repeated ! or ? marks elevate perceived hostility.', 8);
        $score += 8;
    }

    $rephrase = '';
    if ($score >= 70) {
        $rephrase = 'I feel frustrated about this situation and would like to pause so we can talk through it calmly later.';
        $recommendations[] = 'Do not send this message. Severe threat or harassment indicators were flagged.';
        $recommendations[] = 'If you are the recipient, capture screenshots, block/mute the sender, and report to a trusted moderator or counselor.';
    } elseif ($score >= 35) {
        $rephrase = 'I disagree with how this went. Can we reset and talk through what happened respectfully?';
        $recommendations[] = 'Consider switching to the calmer rephrase above before posting.';
        $recommendations[] = 'Avoid pile-ons or exclusionary group comments.';
    } else {
        $recommendations[] = 'Tone appears constructive under POC lexical heuristics.';
    }

    if (empty($signals)) {
        aegis_add_signal($signals, 'TONE_NEUTRAL', 'No harassment cues triggered', 'safe', 'Message shows no matched insult, exclusion, or threat patterns.', 0);
    }

    return [
        'score'           => $score,
        'input_hash'      => hash('sha256', $input),
        'input_preview'   => aegis_truncate_preview($input),
        'signals'         => $signals,
        'recommendations' => $recommendations,
        'rephrase'        => $rephrase,
    ];
}

// ----------------------------------------------------------------------------
// TRACK 3: Intelligent Digital Identity Protection
// ----------------------------------------------------------------------------

function aegis_luhn_valid(string $digits): bool
{
    $len = strlen($digits);
    if ($len < 13 || $len > 19) {
        return false;
    }
    $sum = 0;
    $alt = false;
    for ($i = $len - 1; $i >= 0; $i--) {
        $n = (int) $digits[$i];
        if ($alt) {
            $n *= 2;
            if ($n > 9) {
                $n -= 9;
            }
        }
        $sum += $n;
        $alt = !$alt;
    }
    return ($sum % 10) === 0;
}

/**
 * @param array<string, mixed> $session
 * @return array<string, mixed>
 */
function aegis_score_identity(string $rawInput, array $session = []): array
{
    $input = trim($rawInput);
    $redacted = $input;
    $signals = [];
    $recommendations = [];
    $score = 0;
    $findings = [];

    // 1. Private key headers
    if (preg_match('/-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/', $redacted)) {
        $redacted = '[PRIVATE_KEY_REDACTED]';
        aegis_add_signal($signals, 'SECRET_PRIVATE_KEY', 'PEM private key detected', 'high', 'Private cryptographic key material must never be shared or stored in plaintext.', 55);
        $score += 55;
        $findings[] = 'PRIVATE_KEY';
    }

    // 2. API tokens / keys
    $tokenPatterns = [
        '/\b(sk-[A-Za-z0-9_-]{20,})\b/',
        '/\b(AIza[0-9A-Za-z_-]{20,})\b/',
        '/\b(ghp_[0-9A-Za-z]{20,})\b/',
        '/\b(AKIA[0-9A-Z]{16})\b/',
    ];
    foreach ($tokenPatterns as $tp) {
        if (preg_match($tp, $redacted)) {
            $redacted = (string) preg_replace($tp, '[API_KEY_REDACTED]', $redacted);
            aegis_add_signal($signals, 'SECRET_API_KEY', 'Cloud / API secret token detected', 'high', 'Recognized credential prefix matched and redacted before logging.', 45);
            $score += 45;
            $findings[] = 'API_KEY';
            break;
        }
    }

    // 3. JWT tokens
    if (preg_match('/\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/', $redacted)) {
        $redacted = (string) preg_replace('/\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/', '[JWT_REDACTED]', $redacted);
        aegis_add_signal($signals, 'SECRET_JWT', 'Bearer JWT session token exposed', 'high', 'Active JWT tokens allow session impersonation.', 40);
        $score += 40;
        $findings[] = 'JWT';
    }

    // 4. Credit card numbers (Luhn validated)
    $cardFound = 0;
    $redacted = (string) preg_replace_callback('/\b(?:\d[ -]*?){13,19}\b/', function (array $m) use (&$cardFound): string {
        $digits = (string) preg_replace('/\D/', '', $m[0]);
        if (aegis_luhn_valid($digits)) {
            $cardFound++;
            return '[CARD_REDACTED]';
        }
        return $m[0];
    }, $redacted);
    if ($cardFound > 0) {
        aegis_add_signal($signals, 'PII_CARD', 'Payment card pattern (Luhn-valid)', 'high', $cardFound . ' card-like number(s) automatically redacted.', 40);
        $score += 40;
        $findings[] = 'CARD';
    }

    // 5. Indian PAN / Aadhaar-like / SSN-like
    if (preg_match('/\b[A-Z]{5}\d{4}[A-Z]\b/', $redacted)) {
        $redacted = (string) preg_replace('/\b[A-Z]{5}\d{4}[A-Z]\b/', '[PAN_REDACTED]', $redacted);
        aegis_add_signal($signals, 'PII_PAN', 'National tax ID pattern (PAN)', 'high', 'Tax identifier redacted prior to database storage.', 30);
        $score += 30;
        $findings[] = 'PAN';
    }
    if (preg_match('/\b\d{3}-\d{2}-\d{4}\b/', $redacted)) {
        $redacted = (string) preg_replace('/\b\d{3}-\d{2}-\d{4}\b/', '[SSN_REDACTED]', $redacted);
        aegis_add_signal($signals, 'PII_SSN', 'Government ID pattern (SSN)', 'high', 'SSN-like pattern redacted before storage.', 35);
        $score += 35;
        $findings[] = 'SSN';
    }
    if (preg_match('/\b\d{4}[ -]\d{4}[ -]\d{4}\b/', $redacted)) {
        $redacted = (string) preg_replace('/\b\d{4}[ -]\d{4}[ -]\d{4}\b/', '[GOV_ID_REDACTED]', $redacted);
        aegis_add_signal($signals, 'PII_AADHAAR', '12-digit national ID pattern', 'high', 'Aadhaar-like 12-digit identifier redacted.', 32);
        $score += 32;
        $findings[] = 'GOV_ID';
    }

    // 6. Email addresses
    $emailMatches = preg_match_all('/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i', $redacted);
    if ($emailMatches > 0) {
        $redacted = (string) preg_replace('/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i', '[EMAIL_REDACTED]', $redacted);
        aegis_add_signal($signals, 'PII_EMAIL', 'Email address detected', 'low', $emailMatches . ' email address(es) masked in preview.', 10);
        $score += 10;
        $findings[] = 'EMAIL';
    }

    // 7. Phone numbers
    $phoneMatches = preg_match_all('/(?<!\d)(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}|\d{10})(?!\d)/', $redacted);
    if ($phoneMatches > 0) {
        $redacted = (string) preg_replace('/(?<!\d)(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}|\d{10})(?!\d)/', '[PHONE_REDACTED]', $redacted);
        aegis_add_signal($signals, 'PII_PHONE', 'Phone number detected', 'medium', $phoneMatches . ' phone-like value(s) masked in preview.', 15);
        $score += 15;
        $findings[] = 'PHONE';
    }

    // 8. Impossible-travel / session anomaly metadata
    $prevCountry = strtoupper(trim((string) ($session['prev_country'] ?? '')));
    $currCountry = strtoupper(trim((string) ($session['curr_country'] ?? '')));
    $hoursElapsed = isset($session['hours_elapsed']) && is_numeric($session['hours_elapsed']) ? (float) $session['hours_elapsed'] : null;
    $newDevice = !empty($session['new_device']);
    $unusualHour = !empty($session['unusual_hour']);
    $vpnOrTor = !empty($session['vpn_or_tor']);

    if ($prevCountry !== '' && $currCountry !== '' && $prevCountry !== $currCountry && $hoursElapsed !== null && $hoursElapsed <= 4.0) {
        aegis_add_signal(
            $signals,
            'IMPOSSIBLE_TRAVEL',
            'Impossible-travel session jump',
            'high',
            sprintf('Login country changed %s -> %s within %.1f hours.', $prevCountry, $currCountry, $hoursElapsed),
            35
        );
        $score += 35;
    }
    if ($newDevice) {
        aegis_add_signal($signals, 'NEW_DEVICE', 'Unrecognized device fingerprint', 'medium', 'Session originated from a previously unseen browser/device.', 15);
        $score += 15;
    }
    if ($unusualHour) {
        aegis_add_signal($signals, 'UNUSUAL_HOUR', 'Off-hours login window', 'low', 'Access occurred outside the user baseline schedule.', 10);
        $score += 10;
    }
    if ($vpnOrTor) {
        aegis_add_signal($signals, 'ANON_NETWORK', 'VPN / Tor exit indicator', 'medium', 'Anonymous relay network flagged in session telemetry (POC input).', 18);
        $score += 18;
    }

    if ($score >= 70) {
        $recommendations[] = 'Rotate any exposed API keys, tokens, or credentials immediately.';
        $recommendations[] = 'Revoke active sessions and enforce phishing-resistant MFA (passkey/FIDO2).';
    } elseif ($score >= 35) {
        $recommendations[] = 'Share only the auto-redacted version and confirm the session device is yours.';
    } else {
        $recommendations[] = 'No high-risk PII secrets or impossible-travel anomalies detected.';
    }

    if (empty($signals)) {
        aegis_add_signal($signals, 'NO_PII_DETECTED', 'No exposed secrets found', 'safe', 'Regex & Luhn checks found no sensitive identity markers.', 0);
    }

    $safePreview = 'Redacted preview: ' . ($redacted !== '' ? $redacted : '[session metadata only]');
    if (!empty($findings)) {
        $safePreview = '[' . implode(', ', array_unique($findings)) . '] ' . $redacted;
    }

    return [
        'score'           => $score,
        'input_hash'      => hash('sha256', $input !== '' ? $input : json_encode($session)),
        'input_preview'   => aegis_truncate_preview($safePreview),
        'signals'         => $signals,
        'recommendations' => $recommendations,
        'redacted_text'   => $redacted,
    ];
}

// ----------------------------------------------------------------------------
// TRACK 4: Fake News & Misinformation Detection
// ----------------------------------------------------------------------------

/**
 * @param array<string, mixed> $context
 * @return array<string, mixed>
 */
function aegis_score_misinfo(string $rawInput, array $context = []): array
{
    $input = trim($rawInput);
    $lower = strtolower($input);
    $signals = [];
    $recommendations = [];
    $score = 0;

    $patterns = [
        'CHAIN_AMPLIFY'    => ['/(forward (this )?(to|immediately)|share with \d+|before (it gets|they) delete|viral message|must share)/i', 'Chain-amplification cue', 'high', 'Urgently tells readers to redistribute without checking facts.', 28],
        'SENSATIONAL_HOOK' => ['/(breaking!!|shocking truth|they don\'t want you to know|secretly confirmed|100% real|exposed!!|miracle cure)/i', 'Sensationalist hook', 'medium', 'Emotionally charged headline framing designed to bypass skepticism.', 22],
        'UNVERIFIED_AUTH'  => ['/(a doctor friend|inside source|whatsapp message|leaked memo|someone at the ministry|my uncle works at)/i', 'Unverified anecdotal authority', 'medium', 'Claims authority without naming an accountable source.', 22],
        'FEAR_TRIGGER'     => ['/(banks (will )?freeze|martial law|currency banned|poison in|shutdown tonight|microchips in|emergency curfew)/i', 'Panic / fear-inducing claim', 'high', 'High-stakes claim requiring official primary verification.', 20],
    ];

    foreach ($patterns as $code => [$regex, $label, $severity, $detail, $weight]) {
        if (preg_match($regex, $lower)) {
            aegis_add_signal($signals, $code, $label, $severity, $detail, $weight);
            $score += $weight;
        }
    }

    // Attribution gaps
    $hasUrl = (bool) preg_match('#https?://#i', $input);
    $hasDate = (bool) preg_match('/\b(20\d{2}|jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)\b/i', $lower);
    if (!$hasUrl && strlen($input) >= 40) {
        aegis_add_signal($signals, 'ATTRIBUTION_GAP', 'No linked source or citation', 'medium', 'Claim includes no verifiable URL or primary document reference.', 18);
        $score += 18;
    }
    if (!$hasDate && strlen($input) >= 40) {
        aegis_add_signal($signals, 'MISSING_DATE', 'No publication date marker', 'low', 'Out-of-context recycled stories frequently omit dates.', 10);
        $score += 10;
    }

    if (preg_match('/[!?]{2,}/', $input)) {
        aegis_add_signal($signals, 'EXCLAMATION_SPIKE', 'Excessive exclamation emphasis', 'low', 'Multiple !/? symbols correlate with viral rumor formatting.', 8);
        $score += 8;
    }

    $recommendations[] = 'Verification Checklist: (1) Search the core claim on 2 independent reputable newsrooms.';
    $recommendations[] = '(2) Confirm directly on the official government/organization domain or press release page.';
    $recommendations[] = '(3) Reverse-search attached screenshots or videos to check for older recycled dates.';

    if (empty($signals)) {
        aegis_add_signal($signals, 'LOW_RUMOR_CUES', 'No viral rumor cues matched', 'safe', 'Text lacks typical chain-message or sensationalist markers (not a truth verdict).', 0);
    }

    return [
        'score'           => $score,
        'input_hash'      => hash('sha256', $input),
        'input_preview'   => aegis_truncate_preview($input),
        'signals'         => $signals,
        'recommendations' => $recommendations,
    ];
}

// ----------------------------------------------------------------------------
// TRACK 5: Smart Password & Account Security Assistant (Zero-Knowledge)
// ----------------------------------------------------------------------------

/**
 * Evaluates password posture using metadata whenever supplied by the client.
 * If raw input is accidentally submitted directly, only its derived metrics and
 * SHA-256 hash leave this function — the raw string is NEVER echoed or stored.
 *
 * @param array<string, mixed> $meta
 * @return array<string, mixed>
 */
function aegis_score_password(string $rawInput, array $meta = []): array
{
    $signals = [];
    $recommendations = [];

    if (!empty($meta) && isset($meta['length'])) {
        $length = max(0, min(256, (int) $meta['length']));
        $classes = max(0, min(4, (int) ($meta['classes'] ?? 0)));
        $entropy = max(0.0, min(512.0, (float) ($meta['entropy_bits'] ?? 0)));
        $hasSequence = !empty($meta['has_sequence']);
        $hasRepeat = !empty($meta['has_repeat']);
        $commonHit = !empty($meta['common_hit']);
        $auditHash = isset($meta['client_hash']) && preg_match('/^[a-f0-9]{64}$/i', (string) $meta['client_hash'])
            ? strtolower((string) $meta['client_hash'])
            : hash('sha256', sprintf('zk:%d:%d:%.1f:%d', $length, $classes, $entropy, $commonHit ? 1 : 0));
    } else {
        // Compute metadata strictly in memory, never persist $rawInput
        $length = strlen($rawInput);
        $pool = 0;
        $classes = 0;
        if (preg_match('/[a-z]/', $rawInput)) { $pool += 26; $classes++; }
        if (preg_match('/[A-Z]/', $rawInput)) { $pool += 26; $classes++; }
        if (preg_match('/\d/', $rawInput))    { $pool += 10; $classes++; }
        if (preg_match('/[^a-zA-Z\d]/', $rawInput)) { $pool += 33; $classes++; }
        $entropy = ($length > 0 && $pool > 0) ? round($length * log($pool, 2), 1) : 0.0;
        $hasSequence = (bool) preg_match('/(0123|1234|2345|3456|4567|5678|6789|abcd|bcde|qwer|asdf|zxcv)/i', $rawInput);
        $hasRepeat = (bool) preg_match('/(.)\1{2,}/', $rawInput);
        $commonList = ['password', '123456', 'qwerty', 'admin', 'welcome', 'letmein', 'iloveyou', 'pass@123', 'india123'];
        $commonHit = false;
        $lowerPw = strtolower($rawInput);
        foreach ($commonList as $word) {
            if (str_contains($lowerPw, $word)) {
                $commonHit = true;
                break;
            }
        }
        $auditHash = hash('sha256', 'zk-server:' . $rawInput);
    }

    // Risk score (0 = strongest, 100 = weakest)
    $risk = 0;
    if ($length < 8) {
        aegis_add_signal($signals, 'PW_SHORT', 'Too short (< 8 chars)', 'high', 'Easily cracked by offline GPU brute-force attacks.', 45);
        $risk += 45;
    } elseif ($length < 12) {
        aegis_add_signal($signals, 'PW_MODERATE_LEN', 'Moderate length (8–11 chars)', 'medium', 'Recommend 14+ characters or a 4-word passphrase.', 22);
        $risk += 22;
    } else {
        aegis_add_signal($signals, 'PW_STRONG_LEN', 'Healthy length (' . $length . ' chars)', 'safe', 'Strong length baseline resists guessing.', 0);
    }

    if ($classes < 3) {
        aegis_add_signal($signals, 'PW_LOW_DIVERSITY', 'Low character class diversity (' . $classes . '/4)', 'medium', 'Mixing upper, lower, digits, and symbols expands the search space.', 22);
        $risk += 22;
    } else {
        aegis_add_signal($signals, 'PW_CLASS_OK', 'Good character diversity (' . $classes . '/4)', 'safe', 'Multiple character sets present.', 0);
    }

    if ($commonHit) {
        aegis_add_signal($signals, 'PW_COMMON_WORD', 'Common dictionary/breach substring', 'high', 'Matches a widely reused password pattern (POC local list).', 35);
        $risk += 35;
    }
    if ($hasSequence) {
        aegis_add_signal($signals, 'PW_SEQUENCE', 'Keyboard or numeric sequence', 'medium', 'Predictable runs like 1234 or qwerty lower effective entropy.', 15);
        $risk += 15;
    }
    if ($hasRepeat) {
        aegis_add_signal($signals, 'PW_REPEAT', 'Repeated character run', 'low', 'Three or more identical adjacent characters reduce strength.', 10);
        $risk += 10;
    }

    if ($entropy >= 75 && !$commonHit && $length >= 12) {
        $recommendations[] = 'Strong posture. Store in a reputable password manager and enable passkey/MFA where offered.';
    } else {
        $recommendations[] = 'Use a unique 14+ character passphrase generated by a password manager.';
        $recommendations[] = 'Avoid personal names, dates, keyboard runs, and cross-site password reuse.';
    }
    $recommendations[] = 'Zero-knowledge audit: raw password was NOT transmitted/stored in the incident ledger.';

    $preview = sprintf('[zero-knowledge audit • %d chars • %d/4 classes • ~%.0f bits]', $length, $classes, $entropy);

    return [
        'score'           => $risk,
        'input_hash'      => $auditHash,
        'input_preview'   => $preview,
        'signals'         => $signals,
        'recommendations' => $recommendations,
        'meta'            => [
            'length'       => $length,
            'classes'      => $classes,
            'entropy_bits' => $entropy,
            'common_hit'   => $commonHit,
        ],
    ];
}

// ----------------------------------------------------------------------------
// Optional External / LLM Enrichment Hook (Disabled by default in POC)
// ----------------------------------------------------------------------------

/**
 * @param array<string, mixed> $result
 * @return array<string, mixed>
 */
function aegis_optional_enrich(string $track, array $result): array
{
    $endpoint = aegis_config('AEGIS_ENRICH_ENDPOINT', 'enrich_endpoint', '');
    if ($endpoint === '' || !function_exists('curl_init')) {
        return [
            'enabled'  => false,
            'status'   => 'poc_local_only',
            'provider' => 'deterministic-php-engine',
        ];
    }

    // Safe timeout external call — sends ONLY redacted preview & signals (never raw secrets)
    $ch = curl_init($endpoint);
    if ($ch === false) {
        return ['enabled' => true, 'status' => 'curl_init_failed', 'provider' => 'external'];
    }

    $apiKey = aegis_config('AEGIS_ENRICH_API_KEY', 'enrich_api_key', '');
    $headers = ['Content-Type: application/json'];
    if ($apiKey !== '') {
        $headers[] = 'Authorization: Bearer ' . $apiKey;
    }

    $body = json_encode([
        'track'   => $track,
        'score'   => $result['score'],
        'level'   => $result['level'],
        'preview' => $result['input_preview'],
        'signals' => $result['signals'],
    ]);

    curl_setopt_array($ch, [
        CURLOPT_POST           => true,
        CURLOPT_POSTFIELDS     => $body,
        CURLOPT_HTTPHEADER     => $headers,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT        => 3,
        CURLOPT_CONNECTTIMEOUT => 2,
    ]);

    $response = curl_exec($ch);
    $httpCode = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);

    if ($response === false || $httpCode < 200 || $httpCode >= 300) {
        return [
            'enabled'  => true,
            'status'   => 'fallback_local',
            'httpCode' => $httpCode,
            'provider' => 'external-timeout-or-error',
        ];
    }

    $parsed = json_decode((string) $response, true);
    return [
        'enabled'  => true,
        'status'   => 'enriched',
        'provider' => 'external-hook',
        'summary'  => is_array($parsed) ? (string) ($parsed['summary'] ?? '') : '',
    ];
}
