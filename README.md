# PhishGuardLens // AI Phishing Threat Lab

**Repository:** https://github.com/navindujayashanka/project  
**Web Application:** https://phishguardlense.ct.ws  
**Please Note That there is a vedio in the project drive to install extension. Watch that before setting Up**
**Event:** CONNEXION '26 — Stage 01 (Cybersecurity & Digital Protection)  
**Brand / Team:** Swift Studios

PhishGuardLens is a full-stack **PHP 8.x + MySQL (PDO)** threat analysis platform, interactive **World Map & 6-Page Intelligence Dashboard**, and **Manifest V3 Browser Extension** combining deterministic security heuristics with optional free-tier AI analysis (Gemini → Groq → OpenRouter).

---

## Quick Setup Using `developer.php` (Recommended)

Whether running locally on **XAMPP** or deploying to **InfinityFree / shared hosting**, use the built-in setup console:

1. **Upload / Place Files**
   - **Local XAMPP:** Place the project inside `c:\xampp\htdocs\p1\`.
   - **InfinityFree / Shared Hosting:** Upload the contents of this repo directly into `htdocs/` (`index.php` is already at the root for compatibility).
2. **Open the Developer Console**
   - Local: `http://localhost/p1/aether-lab/public/developer.php`
   - Hosted: `https://your-domain/aether-lab/public/developer.php`
3. **Unlock the Console**
   - Enter the developer password configured in your setup (`1234swift` default hash; override via `AETHER_DEV_HASH` env var or `config/local.php` for production).
4. **Configure Database & Environment**
   - Enter your **DB Host** (e.g. `127.0.0.1` for XAMPP or `sqlXXX.infinityfree.com` for InfinityFree), **DB Port**, **DB Name**, **DB User**, and **DB Password**.
   - Click **Test DB Connection**.
   - Set your **Global Extension API Base URL** (e.g. `http://localhost/p1/aether-lab/api` or `https://your-domain/aether-lab/api`).
   - Optionally add your **Gemini**, **Groq**, or **OpenRouter** API key.
   - Click **Save & Sync Extension Config** (writes gitignored `aether-lab/config/local.php` and syncs `aether-lab/extension/config.json`).
5. **Initialize Database & Demo Data**
   - Click **Initialize Schema on Current DB** (automatically skips `CREATE DATABASE` / `USE` statements so it works cleanly on InfinityFree!).
   - Optionally click **Add Example Data** to load sample global attacks, blocked domains, and threat alerts — or **Remove Example Data Only** / **Clear ALL Threat Data** anytime before judging.

---

## Local CLI Import (Alternative to `developer.php`)

If your local MySQL 8 server uses `caching_sha2_password` (which XAMPP's older `mysql.exe` cannot load), use the PHP PDO importer:

```cmd
c:\xampp\php\php.exe c:\xampp\htdocs\p1\aether-lab\sql\run_import.php
```

---

## Main Application URLs
- **Root Entrypoint (InfinityFree compatible):** `/index.php`
- **Public Text + Image Scanner & Simulator:** `/aether-lab/public/index.php`
- **6-Page Dashboard (Single-Card Login/Register, Fixed Collapsible Sidebar, World Map, Alerts, History, Settings):** `/aether-lab/public/dashboard.php`
- **Admin Intelligence Console (discreet link in footer/sidebar):** `/aether-lab/public/admin.php`
- **Developer Configuration Console:** `/aether-lab/public/developer.php`

---

## Installing the Manifest V3 Browser Extension

1. Download **`aether-shield-extension.zip`** from the website **or** use the local folder `aether-lab/extension/`.
2. Open `chrome://extensions` (or `edge://extensions` / `brave://extensions`).
3. Turn **Developer mode** **ON**.
4. Click **Load unpacked** and select `aether-lab/extension/` (or the extracted zip folder).
5. Open the extension popup — click **Sign In / Register** once on the website, and the extension auto-syncs with your account (`SYNCED`).
6. Use **Capture Screenshot**, **Grab Selection**, **AI Scan**, and **Report & Block** directly on any page.

---

## GitHub Notes (Security)
- `aether-lab/config/local.php` and `aegis-web/config/local.php` are listed in `.gitignore` so database passwords and AI API keys are **never** pushed to GitHub.
- Copy `aether-lab/config/local.php.example` or generate `config/local.php` via `developer.php`.

```powershell
git init
git remote add origin https://github.com/navindujayashanka/project.git
git status
```

---

## Documentation
- Full competition submission doc (problem statement, architecture, AI disclosure, future improvements): [SUBMISSION_DOC.md](SUBMISSION_DOC.md)
