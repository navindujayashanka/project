<?php
/**
 * AETHER // AI Phishing Threat Lab — Free No-Card AI Provider Chain
 * Order:
 *   1. Google AI Studio (Gemini API) — primary Text + Image analyzer
 *   2. GroqCloud (OpenAI-compatible) — ultra-fast JSON fallback on 429/error
 *   3. OpenRouter (openrouter/free)  — secondary free-tier router fallback
 *   4. Deterministic local heuristics — guaranteed offline safety net
 *
 * Security: Redacts secrets/PII before sending anything externally.
 * Strictly enforces JSON schema: score, verdict, signals, recommended_action,
 * provider_used, is_fallback.
 */

declare(strict_types=1);

require_once __DIR__ . '/heuristics.php';

/**
 * Analyze text/URL and optional base64 image using the provider chain.
 *
 * @param array<string, mixed>|null $imageMeta  ['present', 'original_name', 'mime', 'size', 'base64']
 * @return array<string, mixed>
 */
function aether_analyze_threat(string $rawInput, ?array $imageMeta = null, ?PDO $pdo = null): array
{
    $baseline = aether_heuristic_analyze($rawInput, $imageMeta, $pdo);
    $safeText = aether_redact_secrets(trim($rawInput));

    $systemPrompt = 'You are AETHER, a cybersecurity phishing triage engine. '
        . 'Analyze the provided URL, message text, and/or screenshot image for phishing, smishing, impersonation, QR lures, or credential harvesting. '
        . 'Respond ONLY with valid JSON containing keys: '
        . '"score" (integer 0-100), '
        . '"verdict" ("SAFE"|"SUSPICIOUS"|"MALICIOUS"), '
        . '"signals" (array of objects with "label", "severity" in ["safe","low","medium","high"], "detail"), '
        . '"recommended_action" (concise string under 220 chars).';

    $providersTried = [];

    // 1. Gemini API (Text + optional Image)
    $geminiKey = aether_env('GEMINI_API_KEY', 'gemini_api_key', '');
    if ($geminiKey !== '' && function_exists('curl_init')) {
        $providersTried[] = 'gemini';
        $res = aether_call_gemini($geminiKey, $systemPrompt, $safeText, $imageMeta);
        if ($res !== null) {
            return aether_merge_ai_result($baseline, $res, 'gemini', false, $providersTried);
        }
    }

    // 2. GroqCloud (fast text fallback)
    $groqKey = aether_env('GROQ_API_KEY', 'groq_api_key', '');
    if ($groqKey !== '' && $safeText !== '' && function_exists('curl_init')) {
        $providersTried[] = 'groq';
        $res = aether_call_openai_compat(
            'https://api.groq.com/openai/v1/chat/completions',
            $groqKey,
            aether_env('GROQ_MODEL', 'groq_model', 'llama-3.3-70b-versatile'),
            $systemPrompt,
            $safeText,
            4
        );
        if ($res !== null) {
            return aether_merge_ai_result($baseline, $res, 'groq', true, $providersTried);
        }
    }

    // 3. OpenRouter (openrouter/free fallback)
    $orKey = aether_env('OPENROUTER_API_KEY', 'openrouter_api_key', '');
    if ($orKey !== '' && $safeText !== '' && function_exists('curl_init')) {
        $providersTried[] = 'openrouter';
        $res = aether_call_openai_compat(
            'https://openrouter.ai/api/v1/chat/completions',
            $orKey,
            aether_env('OPENROUTER_MODEL', 'openrouter_model', 'openrouter/free'),
            $systemPrompt,
            $safeText,
            5,
            ['HTTP-Referer: http://localhost/p1/aether-lab', 'X-Title: AETHER Threat Lab']
        );
        if ($res !== null) {
            return aether_merge_ai_result($baseline, $res, 'openrouter', true, $providersTried);
        }
    }

    // 4. Guaranteed offline heuristic safety net
    $baseline['providers_tried'] = $providersTried;
    return $baseline;
}

/**
 * Call Google AI Studio Gemini generateContent API.
 *
 * @param array<string, mixed>|null $imageMeta
 * @return array<string, mixed>|null
 */
function aether_call_gemini(string $apiKey, string $systemPrompt, string $text, ?array $imageMeta): ?array
{
    $model = aether_env('GEMINI_MODEL', 'gemini_model', 'gemini-2.0-flash');
    $url = 'https://generativelanguage.googleapis.com/v1beta/models/' . rawurlencode($model) . ':generateContent?key=' . rawurlencode($apiKey);

    $parts = [['text' => $systemPrompt . "\n\nTARGET INPUT:\n" . ($text !== '' ? $text : '[See attached image]')]];
    if (is_array($imageMeta) && !empty($imageMeta['base64']) && !empty($imageMeta['mime'])) {
        $parts[] = [
            'inline_data' => [
                'mime_type' => (string) $imageMeta['mime'],
                'data'      => (string) $imageMeta['base64'],
            ],
        ];
    }

    $payload = json_encode([
        'contents' => [['parts' => $parts]],
        'generationConfig' => [
            'temperature'      => 0.1,
            'responseMimeType' => 'application/json',
        ],
    ]);

    $ch = curl_init($url);
    if ($ch === false) {
        return null;
    }
    curl_setopt_array($ch, [
        CURLOPT_POST           => true,
        CURLOPT_POSTFIELDS     => $payload,
        CURLOPT_HTTPHEADER     => ['Content-Type: application/json'],
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT        => 6,
        CURLOPT_CONNECTTIMEOUT => 3,
    ]);
    $raw = curl_exec($ch);
    $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);

    if (!is_string($raw) || $code < 200 || $code >= 300) {
        return null;
    }
    $decoded = json_decode($raw, true);
    $jsonText = $decoded['candidates'][0]['content']['parts'][0]['text'] ?? '';
    return aether_parse_llm_json((string) $jsonText);
}

/**
 * Call OpenAI-compatible JSON endpoint (GroqCloud / OpenRouter).
 *
 * @param array<int, string> $extraHeaders
 * @return array<string, mixed>|null
 */
function aether_call_openai_compat(
    string $endpoint,
    string $apiKey,
    string $model,
    string $systemPrompt,
    string $text,
    int $timeout = 4,
    array $extraHeaders = []
): ?array {
    $headers = array_merge([
        'Content-Type: application/json',
        'Authorization: Bearer ' . $apiKey,
    ], $extraHeaders);

    $payload = json_encode([
        'model' => $model,
        'temperature' => 0.1,
        'response_format' => ['type' => 'json_object'],
        'messages' => [
            ['role' => 'system', 'content' => $systemPrompt],
            ['role' => 'user', 'content' => $text],
        ],
    ]);

    $ch = curl_init($endpoint);
    if ($ch === false) {
        return null;
    }
    curl_setopt_array($ch, [
        CURLOPT_POST           => true,
        CURLOPT_POSTFIELDS     => $payload,
        CURLOPT_HTTPHEADER     => $headers,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT        => $timeout,
        CURLOPT_CONNECTTIMEOUT => 2,
    ]);
    $raw = curl_exec($ch);
    $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);

    if (!is_string($raw) || $code < 200 || $code >= 300) {
        return null;
    }
    $decoded = json_decode($raw, true);
    $content = $decoded['choices'][0]['message']['content'] ?? '';
    return aether_parse_llm_json((string) $content);
}

/**
 * Strictly parse & sanitize LLM JSON output.
 *
 * @return array<string, mixed>|null
 */
function aether_parse_llm_json(string $raw): ?array
{
    $clean = trim($raw);
    $clean = (string) preg_replace('/^```(?:json)?\s*/i', '', $clean);
    $clean = (string) preg_replace('/\s*```$/', '', $clean);
    $parsed = json_decode($clean, true);
    if (!is_array($parsed) || !isset($parsed['score'])) {
        return null;
    }
    $score = max(0, min(100, (int) $parsed['score']));
    $verdict = strtoupper(trim((string) ($parsed['verdict'] ?? '')));
    if (!in_array($verdict, ['SAFE', 'SUSPICIOUS', 'MALICIOUS'], true)) {
        $verdict = aether_score_to_verdict($score);
    }

    $signals = [];
    if (is_array($parsed['signals'] ?? null)) {
        foreach (array_slice($parsed['signals'], 0, 8) as $s) {
            if (!is_array($s)) {
                continue;
            }
            $sev = strtolower((string) ($s['severity'] ?? 'medium'));
            if (!in_array($sev, ['safe', 'low', 'medium', 'high'], true)) {
                $sev = 'medium';
            }
            $signals[] = [
                'label'    => mb_substr((string) ($s['label'] ?? 'Signal'), 0, 120, 'UTF-8'),
                'severity' => $sev,
                'detail'   => mb_substr((string) ($s['detail'] ?? ''), 0, 260, 'UTF-8'),
            ];
        }
    }

    return [
        'score'              => $score,
        'verdict'            => $verdict,
        'signals'            => $signals,
        'recommended_action' => mb_substr(trim((string) ($parsed['recommended_action'] ?? '')), 0, 300, 'UTF-8'),
    ];
}

/**
 * Merge AI output with heuristic baseline (keeps blocklist overrides intact).
 *
 * @param array<string, mixed> $baseline
 * @param array<string, mixed> $ai
 * @param array<int, string>   $tried
 * @return array<string, mixed>
 */
function aether_merge_ai_result(array $baseline, array $ai, string $provider, bool $isFallback, array $tried): array
{
    $blScore = (int) $baseline['score'];
    $aiScore = (int) $ai['score'];
    // Never let an LLM downgrade a confirmed blocklist hit
    $finalScore = max($blScore >= 70 ? $blScore : 0, (int) round($aiScore * 0.75 + $blScore * 0.25));
    $finalScore = max(0, min(100, $finalScore));

    $mergedSignals = array_slice(array_merge($ai['signals'], $baseline['signals']), 0, 8);

    return [
        'score'              => $finalScore,
        'verdict'            => aether_score_to_verdict($finalScore),
        'domain'             => $baseline['domain'],
        'similarity_key'     => $baseline['similarity_key'],
        'redacted_preview'   => $baseline['redacted_preview'],
        'ioc_hash'           => $baseline['ioc_hash'],
        'signals'            => $mergedSignals,
        'recommended_action' => $ai['recommended_action'] !== '' ? $ai['recommended_action'] : $baseline['recommended_action'],
        'provider_used'      => $provider,
        'is_fallback'        => $isFallback,
        'providers_tried'    => $tried,
    ];
}
