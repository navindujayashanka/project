# AegisAI Suite & PhishGuard Lens

**CONNEXION '26 — Stage 01 (Cybersecurity and Digital Protection)** · Built under **Swift Studios**

A cohesive, production-structured Proof of Concept (POC) consisting of:
1. **`aegis-web/`** — PHP 8.x + MySQL (PDO) 5-track detection workbench, telemetry dashboard, domain policy manager, and triage REST API.
2. **`phishguard-ext/`** — Manifest V3 browser extension providing fast URL risk cues, read-only webmail warning banners (`#pg-banner` in closed Shadow DOM), context-menu scanning, and backend sync with offline **Local Fallback**.

---

## Explicit POC & AI Disclosure
- All five detection tracks (`phishing`, `bullying`, `identity`, `misinfo`, `password`) run **deterministic, explainable heuristics** in PHP (`aegis-web/lib/scorer.php`) and JavaScript (`phishguard-ext/background.js`).
- Seed rows in `aegis-web/sql/schema.sql` are clearly labeled **POC sample data**.
- Optional external/LLM enrichment (`AEGIS_ENRICH_ENDPOINT`) is **disabled by default** and has a strict 3-second cURL timeout.
- **Browser boundary honesty:** The extension never claims silent inbox deletion inside Gmail/Outlook. It performs read-only cue detection, displays an isolated warning banner, and lets the user **Copy Report**, **Report to SOC**, or **Dismiss**.
- **Zero raw secret storage:** Password checks evaluate locally in the browser using Web Crypto SHA-256 metadata (`length`, `classes`, `entropy_bits`, `common_hit`, `client_hash`). Identity scans automatically redact cards (Luhn-checked), API keys, JWTs, PEM private keys, PAN/SSN/12-digit IDs, emails, and phone numbers before persisting previews.

---

## Folder Structure
```text
c:\xampp\htdocs\p1\
├── aegis-web/
│   ├── config/
│   │   ├── db.php         # Env/local.php PDO connection, security headers, rate limiter
│   │   └── cors.php       # Strict origin allowlist + chrome-extension://<ID> matching
│   ├── api/
│   │   ├── scan.php       # POST: rate-limited 5-track scorer + DB ledger insert
│   │   ├── incidents.php  # GET: filter/search incidents + aggregate KPIs
│   │   ├── status.php     # POST: update disposition & analyst notes + audit event
│   │   ├── lists.php      # GET/POST: manage domain allowlist/blocklist
│   │   └── export.php     # GET: streaming CSV/JSON export with formula neutralization
│   ├── lib/
│   │   └── scorer.php     # Deterministic 5-track engine + optional cURL enrichment hook
│   ├── public/
│   │   ├── index.php      # Liquid Glass dark/light 5-track workbench & triage queue
│   │   ├── assets/app.css
│   │   ├── assets/app.js
│   │   └── .htaccess      # CSP, X-Content-Type-Options, X-Frame-Options, deny .sql/.env
│   └── sql/
│       └── schema.sql     # Normalized MySQL 8+ / MariaDB schema + POC seeds
└── phishguard-ext/
    ├── manifest.json      # MV3 minimal permissions + explicit host_permissions
    ├── background.js      # Fast local scoring, context menu, API sync + offline fallback
    ├── content.js         # Read-only webmail scanner + closed Shadow DOM #pg-banner
    ├── popup.html
    ├── popup.js
    └── icons/             # icon16.png, icon48.png, icon128.png
```

---

## Quick Setup (XAMPP on Windows)

### 1. Start Apache & MySQL and import `schema.sql`
Using phpMyAdmin or MySQL CLI:
```powershell
c:\xampp\mysql\bin\mysql.exe -u root < c:\xampp\htdocs\p1\aegis-web\sql\schema.sql
```
*(Optional)* Set non-default DB credentials via environment variables (`AEGIS_DB_HOST`, `AEGIS_DB_PORT`, `AEGIS_DB_NAME`, `AEGIS_DB_USER`, `AEGIS_DB_PASS`) or create an untracked `aegis-web/config/local.php`:
```php
<?php
return [
    'db_user' => 'root',
    'db_pass' => '',
    // Comma-separated 32-char Chrome extension IDs:
    'extension_ids' => '',
    // Dev-only toggle for unpacked MV3 extension testing (set '0' in production):
    'cors_dev_allow_extensions' => '1',
];
```

### 2. Open the Web Workbench
Visit:
```text
http://localhost/p1/aegis-web/public/index.php
```

### 3. Load the Browser Extension (`phishguard-ext/`)
1. Open `chrome://extensions` (or `edge://extensions`).
2. Enable **Developer mode**.
3. Click **Load unpacked** and select `c:\xampp\htdocs\p1\phishguard-ext`.
4. Copy the generated 32-character Extension ID and add it to `AEGIS_EXTENSION_IDS` or `aegis-web/config/local.php` (`'extension_ids' => '<ID>'`).
   For quick local demos before pinning an ID, set `'cors_dev_allow_extensions' => '1'` in `config/local.php` (never enable in production).

---

## Verification Checklist & Smoke Tests

### A. API Smoke Tests (PowerShell / curl)
```powershell
# 1. List incidents & KPIs
curl.exe -s http://localhost/p1/aegis-web/api/incidents.php

# 2. Score a phishing URL
curl.exe -s -X POST http://localhost/p1/aegis-web/api/scan.php `
  -H "Content-Type: application/json" `
  -d "{\"track\":\"phishing\",\"source\":\"web\",\"input\":\"http://secure-verify-otp.xyz/login?urgent=1\"}"

# 3. Score a zero-knowledge password audit (metadata only)
curl.exe -s -X POST http://localhost/p1/aegis-web/api/scan.php `
  -H "Content-Type: application/json" `
  -d "{\"track\":\"password\",\"source\":\"web\",\"meta\":{\"length\":16,\"classes\":4,\"entropy_bits\":95.2,\"has_sequence\":false,\"has_repeat\":false,\"common_hit\":false}}"

# 4. Update incident status
curl.exe -s -X POST http://localhost/p1/aegis-web/api/status.php `
  -H "Content-Type: application/json" `
  -d "{\"public_id\":\"AEG26POC0002\",\"status\":\"resolved\",\"notes\":\"Rotated test key\"}"

# 5. Export CSV (verify formula neutralization on =, +, -, @)
curl.exe -s -I "http://localhost/p1/aegis-web/api/export.php?format=csv"
```

### B. Security & Hardening Verification
- [x] **Every `fetch()` route verified** against existing `api/*.php` endpoints (`scan.php`, `incidents.php`, `status.php`, `lists.php`).
- [x] **Parameterized PDO everywhere** (`ATTR_EMULATE_PREPARES => false`, `ATTR_ERRMODE => ERRMODE_EXCEPTION`).
- [x] **Zero hardcoded credentials** (env vars + untracked `config/local.php` override).
- [x] **CSV formula-injection neutralized** in `api/export.php` (prefixes leading `=`, `+`, `-`, `@`, `\t`, `\r` with `'`).
- [x] **Per-IP rate limiting** via atomic `flock` window files returning HTTP `429` + `Retry-After`.
- [x] **XSS safety** — all DOM rendering in `app.js`, `popup.js`, and `content.js` uses `textContent` / `createElement`.
- [x] **Strict CSP & security headers** in `public/.htaccess` (`default-src 'self'`, `script-src 'self'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`).
- [x] **CORS allowlist** rejects unauthorized origins on preflight and scopes `chrome-extension://` strictly unless dev toggle is enabled.

---

## Upgrade Path to Production
- Replace deterministic heuristics in `lib/scorer.php` with curated threat-intel feeds (PhishTank, OpenPhish, Safe Browsing) and calibrated ML/LLM classifiers behind `AEGIS_ENRICH_ENDPOINT`.
- Enforce session/JWT authentication on `status.php`, `lists.php`, and `export.php` using the normalized `users` table (`password_hash` with bcrypt/Argon2id).
- Move per-IP rate limiting to Redis/Memcached behind a reverse proxy with HTTPS/HSTS enforced.
