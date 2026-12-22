# PhishGuardLens // AI Phishing Threat Lab — Competition Submission Documentation

## 1. Project Title & Team Details
- **Project Title:** PhishGuardLens (with PhishGuardLens Manifest V3 Extension)
- **GitHub Repository:** https://github.com/navindujayashanka/project
- **Event:** CONNEXION '26 — Stage 01 (Cybersecurity & Digital Protection)
- **Team / Brand:** Swift Studios *(Add full member names, student IDs, and roles here before final upload)*

---

## 2. Problem Statement
Modern phishing attacks powered by generative AI no longer contain obvious spelling mistakes or awkward formatting. Attackers produce believable spear-phishing emails, lookalike sign-in pages, SMS micro-fee lures, and QR/screenshot scams that bypass legacy static blocklists and deceive everyday users.

---

## 3. Proposed Solution
AETHER combines **deterministic offline security heuristics**, **free-tier AI analysis (text + screenshot vision)**, a **shared live blocklist**, a **6-page intelligence dashboard with an interactive World Map**, and a **Manifest V3 browser extension** that warns and blocks reported phishing domains in real time.

---

## 4. Key Features
- **Unified Text, URL & Screenshot Scanner (`public/index.php`):** Analyzes URLs, email/SMS snippets, and uploaded screenshots/QR images (PNG/JPEG/WEBP, max 4 MB), outputting a 0–100 risk score, signal weights, and recommended action.
- **Quick Guest Access + Member Portal (`public/dashboard.php`):** Offers 5 free quick guest scans (session + cookie tracked), then a single-card tabbed **Sign In / Register** flow unlocking unlimited scans, saved history, live community attack alerts, and evidence thumbnails.
- **Interactive Full-Size World Map:** Displays coarse country-level threat centroids over a minimalist world map (`assets/world-map.jpg`). Clicking any country marker shows latest attack time, top campaign cluster, recent incidents, saved screenshot links, and regional CERT authority contacts.
- **Post-Rating Actions:** One-click **Block Domain** (syncs live to the browser extension) and **Report to Authorities** (generates an AES-256-GCM encrypted *draft* CERT/abuse dispatch packet with downloadable JSON/TXT and `mailto:` templates — never faking silent government submission).
- **AETHER Shield Browser Extension (`aether-lab/extension/`):**
  - Auto-syncs with the user's web session (`api/auth_status.php`).
  - Captures current-page screenshots (`captureVisibleTab`), grabs selected text, scans with AI, reports & blocks domains live, and shows a full-page **Block Interstitial** for reported sites.
  - Downloadable directly as a `.zip` from the web app (`api/download_extension.php`).
- **Dark & Light Themes:** Responsive glassmorphic UI using standard system cursor accessibility.
- **Admin & Developer Consoles (`admin.php`, `developer.php`):** Session-authenticated triage, encrypted audit trail viewer, CSV/JSON export with formula-injection neutralization, custom DB host switcher (XAMPP / InfinityFree / custom MySQL), live PDO test, and global extension URL sync.

---

## 5. Technologies, Languages, Frameworks, Databases & APIs Used
- **Languages:** PHP 8.x, JavaScript (ES2022), SQL, HTML5, CSS3
- **Database:** MySQL 8.x / MariaDB via PDO (`ERRMODE_EXCEPTION`, `EMULATE_PREPARES = false`)
- **Security Primitives:** `password_hash` / `password_verify` (bcrypt), `AES-256-GCM` authenticated encryption at rest, `SHA-256` IOC hashing, CSRF tokens, strict CORS allowlist, per-IP file-locked rate limiting (HTTP 429), MIME checking via `finfo`, CSV formula-injection neutralization
- **Browser Platform:** Chrome / Edge / Brave **Manifest V3** (`tabs`, `storage`, `activeTab`, `contextMenus`, `scripting`)
- **Fonts:** Space Grotesk, Inter, JetBrains Mono (Google Fonts)
- **External APIs (Optional / Configurable):**
  - Google AI Studio (Gemini API) — primary text + image analyzer
  - GroqCloud OpenAI-compatible API — fast JSON fallback
  - OpenRouter (`openrouter/free`) — secondary fallback

---

## 6. AI Tools Disclosure
In compliance with competition rules:
1. **Google Gemini API (`gemini-2.0-flash`, configurable):** Integrated at runtime via `aether-lab/lib/ai_analyzer.php` to classify pasted text/URLs and uploaded screenshot images into structured JSON risk verdicts (`score`, `verdict`, `signals`, `recommended_action`).
2. **GroqCloud & OpenRouter (`openrouter/free`):** Optional fallback LLM providers used if Gemini returns HTTP 429 or times out.
3. **Deterministic Non-AI Safety Net:** `aether-lab/lib/heuristics.php` always executes locally (punycode, raw IP hosts, risky TLDs, urgency/OTP cues, active blocklist checks) so scoring works even without any AI key or internet access.
4. **AI Development Assistant:** Antigravity (AI coding assistant) was used to scaffold, refactor, and review parts of the PHP, SQL, JS, and Manifest V3 extension code, with all features verified and tested locally.

---

## 7. Setup Instructions

### A. Local XAMPP (Windows)
1. Place the project folder at `c:\xampp\htdocs\p1\`.
2. Start **Apache** and **MySQL** (MySQL 8 with user `root`, password `1234` in `aether-lab/config/local.php`).
3. Import both schemas using PHP PDO (supports MySQL 8 `caching_sha2_password`):
   ```cmd
   c:\xampp\php\php.exe c:\xampp\htdocs\p1\aether-lab\sql\run_import.php
   ```
4. Open in browser:
   - Root entry: `http://localhost/p1/`
   - Public scanner: `http://localhost/p1/aether-lab/public/index.php`
   - User dashboard: `http://localhost/p1/aether-lab/public/dashboard.php`
   - Developer console: `http://localhost/p1/aether-lab/public/developer.php`

### B. InfinityFree / Shared Hosting Deployment
1. Upload the contents of `c:\xampp\htdocs\p1\` directly into your hosting `htdocs/` folder (`index.php` is already at the root).
2. Open `https://your-domain/aether-lab/public/developer.php`, unlock it, enter your hosting **MySQL Host, DB Name, Username, and Password**, click **Test DB Connection**, then **Save & Sync Extension Config**, and finally **Initialize Schema on Current DB**.

### C. Browser Extension (Chrome / Edge / Brave)
1. Download `aether-shield-extension.zip` from the web app **or** select `c:\xampp\htdocs\p1\aether-lab\extension`.
2. Open `chrome://extensions`, enable **Developer mode**, click **Load unpacked**, and select the extension folder.
3. Log in once on `dashboard.php` — the extension detects your session automatically.

---

## 8. Future Improvements
- Integrate verified real-time threat-intelligence feeds (OpenPhish, PhishTank, Google Safe Browsing).
- Add automated OCR + QR decoding inside the backend worker before AI analysis.
- Implement Web Push / email digest subscriptions for opt-in community alerts.
- Replace file-based rate limiting with Redis and enforce centralized admin RBAC with 2FA.
- Publish the Manifest V3 extension to the Chrome Web Store to lock down exact production origin policies.
