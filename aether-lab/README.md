# AETHER // AI Phishing Threat Lab

Full-stack **PHP 8.x + MySQL (PDO)** web platform, **Admin World-Map Intelligence Dashboard**, and **Manifest V3 Browser Extension** preserving the obsidian (`#050508`) & aurora liquid-glass design language.

## Quick Setup (XAMPP on Windows)

### 1. Import Schema
```powershell
c:\xampp\mysql\bin\mysql.exe -u root < c:\xampp\htdocs\p1\aether-lab\sql\schema.sql
```

### 2. Configure API Keys & Encryption Key (No Hardcoded Secrets)
Copy `config/local.php.example` to `config/local.php` (gitignored) and add your keys:
- `gemini_api_key`: Google AI Studio key (primary Text + Image analyzer)
- `groq_api_key`: GroqCloud key (`gsk_...`, fast JSON fallback on 429)
- `openrouter_api_key`: OpenRouter key (`openrouter/free` secondary fallback)
- `enc_key`: Generate with `php -r "echo base64_encode(random_bytes(32));"`

Or pass them via environment variables: `GEMINI_API_KEY`, `GROQ_API_KEY`, `OPENROUTER_API_KEY`, `AETHER_ENC_KEY`.

### 3. Create an Admin User for `admin.php`
```powershell
c:\xampp\php\php.exe -r "echo password_hash('ChangeMeStrong!', PASSWORD_BCRYPT) . PHP_EOL;"
```
Insert the printed hash into `aether_lab.users`:
```sql
INSERT INTO `users` (`email`, `name`, `role`, `password_hash`)
VALUES ('admin@aether.local', 'AETHER Analyst', 'admin', '<PASTE_HASH>');
```

### 4. Open Public Lab & Admin World Map
- Public Scanner & Simulator: `http://localhost/p1/aether-lab/public/index.php`
- Admin World-Map Dashboard: `http://localhost/p1/aether-lab/public/admin.php`

### 5. Load Browser Extension (`aether-lab/extension/`)
1. Open `chrome://extensions` and enable **Developer mode**.
2. Click **Load unpacked** and select `c:\xampp\htdocs\p1\aether-lab\extension`.
3. Add the generated 32-char extension ID to `config/local.php` (`'extension_ids' => '<ID>'`) or keep `'cors_dev_allow_extensions' => '1'` for local demos only.

## Curl Smoke Tests
```powershell
# 1. Text/URL scan
curl.exe -s -X POST http://localhost/p1/aether-lab/api/scan.php `
  -F "input=https://doc-sign-aether.cloud/review/99412" -F "source=web"

# 2. Fetch extension blocklist feed
curl.exe -s http://localhost/p1/aether-lab/api/blocklist.php

# 3. Generate encrypted draft authority packet
curl.exe -s -X POST http://localhost/p1/aether-lab/api/report_authority.php `
  -H "Content-Type: application/json" `
  -d "{\"domain\":\"doc-sign-aether.cloud\",\"score\":94,\"verdict\":\"MALICIOUS\",\"summary\":\"POC test\"}"
```

## Security & POC Disclosures
- **Honest Authority Reporting:** `api/report_authority.php` produces an AES-256-GCM encrypted *draft* dispatch packet for manual submission — it never fakes a live government API call.
- **Coarse Geo Map:** World map plots country-level centroids only (never exact home street GPS).
- **CSV Injection Defense:** `api/incident_status.php?export=csv` neutralizes leading `=`, `+`, `-`, `@`, `\t`, and `\r`.
- **Upload Validation:** `api/scan.php` enforces MIME (`image/png`, `image/jpeg`, `image/webp`) and a 4 MB cap via `finfo`.
- **AI Fallback:** If free-tier APIs rate-limit or have no key configured, `lib/heuristics.php` guarantees deterministic scoring.
