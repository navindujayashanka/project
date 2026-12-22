<?php
/**
 * Local untracked configuration (gitignored).
 * Never commit this file to a public repository.
 */
return [
    'db_host' => '127.0.0.1',
    'db_port' => '3306',
    'db_name' => 'aether_lab',
    'db_user' => 'root',
    'db_pass' => '1234',

    // Google AI Studio / Gemini key configured for live scans (heuristics fallback on 429/error)
    'gemini_api_key'     => 'AQ.Ab8RN6KcHU0-4XeL1M7DySxI7UTWxiUb6zY6kunOsLKqSKE7HA',
    'gemini_model'       => 'gemini-2.0-flash',
    'groq_api_key'       => '',
    'openrouter_api_key' => '',

    // Generate a permanent random 32-byte key for production via:
    //   php -r "echo base64_encode(random_bytes(32));"
    'enc_key' => '',

    'extension_ids'             => '',
    'cors_dev_allow_extensions' => '1',
];
