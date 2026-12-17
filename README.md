# ZAP Autonomous Security Scan & AI Triage Agent

A production-hardened OWASP ZAP orchestration and AI vulnerability triage agent built in **Node.js** and **Python**. It automates target SSRF checks, authenticated login resolution, OWASP ZAP quick/deep scanning, two-pass AI false-positive triage (`C01`–`C21` skill families), and client-ready offline HTML / Markdown / JSON reporting with tamper-evident SHA-256 audit logs.

---

## Architecture (4 Phases)

1. **`[1/4] AUTHENTICATE`** — Structural form detection anchored on `<input type="password">`, action endpoint resolution (e.g., `login.jsp` -> `/doLogin`), manual redirect following with cookie-jar merging across `302` hops, origin pinning, optional browser SPA fallback, and redacted `auth.log`.
2. **`[2/4] SCAN`** — Runs OWASP ZAP directly via `java -jar zap-*.jar` (`shell: false`, avoiding Windows `.bat` / `cmd.exe` wrapper issues). Credentials reach ZAP **only** through `ZAP_AGENT_USER` / `ZAP_AGENT_PASS` environment variables or runtime Replacer headers—never written into YAML plans or logs. Enforces per-phase limits (`5m` spider, `8m` JS spider, `3m` passive wait, `20m` active scan, `3m` per rule, `60s` per HTTP request), polls every `10s`, prints `45s` heartbeats, and cleans up the ZAP process tree on every exit.
3. **`[3/4] VALIDATE`** — Classifies findings into **21 vulnerability families (`C01`–`C21`)**, wraps scanner evidence in `<UNTRUSTED_SCANNER_EVIDENCE>` prompt-injection guards, and runs two-pass AI triage via **Antigravity CLI (`agy`)**, **GitHub Copilot CLI (`copilot`)**, or **Claude CLI (`claude`)** (with automatic deterministic fallback if AI is unavailable).
4. **`[4/4] REPORT`** — Generates self-contained offline `security_report_*.html` (strict CSP, full HTML escaping, KPIs, severity charts, filter tabs, `VULN-001` cards), `.md`, `.json`, `triage-summary.json`, and SHA-256 hash-chained `audit-chain.jsonl`.

---

## How to Run This Agent on Another System (Windows / Linux / macOS)

### 1. Prerequisites
Install the required runtimes on the target machine:
- **Node.js** `>= 20` (`node -v`)
- **Python** `>= 3.10` (`python --version` — uses standard library only, no extra `pip` packages needed)
- **Java** `>= 17` (`java -version`)
- **OWASP ZAP** (desktop/CLI installation containing `zap.bat` on Windows or `zap.sh` on Linux/macOS)
- **AI Review CLI (Optional — choose one):**
  - **GitHub Copilot CLI (`copilot`)** — `npm install -g @github/copilot` (or GitHub Copilot CLI binary on `PATH`)
  - **Antigravity CLI (`agy`)**
  - **Claude CLI (`claude`)**
  - *(If no AI CLI is installed, the agent still runs using deterministic fallback triage or `--no-ai`.)*

### 2. Clone & Configure `.env`
```powershell
git clone <your-repo-url>
cd zap-agent
cp .env.example .env    # PowerShell: Copy-Item .env.example .env
```

Edit `.env` for your system:

#### A) Point `ZAP_PATH` to `zap.bat` (Windows) or `zap.sh` (Linux/macOS)
```ini
# Windows (point to zap.bat; the agent automatically resolves the adjacent zap-*.jar and runs java -jar safely)
ZAP_PATH=C:\Program Files\ZAP\Zed Attack Proxy\zap.bat

# Linux / macOS
# ZAP_PATH=/usr/share/zaproxy/zap.sh
```
*(If `ZAP_PATH` is left blank, the agent auto-checks standard installation directories on Windows, Linux, and macOS.)*

#### B) Configure AI Review with **GitHub Copilot CLI** (or `agy` / `claude`)
To use **GitHub Copilot CLI** for Phase `[3/4] VALIDATE`:
```ini
AI_ENABLED=true
AI_CLI_BIN=copilot
```
Make sure GitHub Copilot CLI is signed in before starting a scan:
```powershell
# Verify Copilot CLI is installed and authenticated
copilot --version
copilot -p "Reply with OK" --silent
```
*(Or authenticate non-interactively by exporting `GITHUB_TOKEN` / `COPILOT_GITHUB_TOKEN` in your terminal before running.)*

To use **Antigravity CLI (`agy`)** instead:
```ini
AI_ENABLED=true
AI_CLI_BIN=agy
AI_AGY_SANDBOX=true
AI_AGY_EFFORT=medium
```

### 3. Verify System & AI CLI Readiness + Run Tests
```powershell
npm run check     # Verifies Node, Python, Java, zap.bat/zap.sh, browser, and AI CLI (copilot/agy/claude)
npm test          # Runs 30 Node.js security/unit tests + 7 Python triage/report tests
```

### 4. Start the Agent (Single Command)
Run `npm start` (or `node main.js`) — it automatically runs the pre-flight readiness check and walks through the interactive setup:
```powershell
npm start
```
You will be asked once in sequence:
1. **Target URL** (e.g., `http://demo.testfire.net/` or `http://localhost:3000`)
2. **Login URL** (press `Enter` for unauthenticated scan, `"same"` for target URL, or enter login page URL)
3. **Username / Email** & **Password (hidden)** *(only if a Login URL was entered)*
4. **Scope path** (press `Enter` for full site, or e.g. `/api/v1/*`)
5. **Scan depth** (`quick` or `deep`, `Enter` for `deep`)
6. **Start scan? (`yes / no`)** after reviewing the `Scan Summary` table

### 5. Non-Interactive CLI & Report Rebuilding
```powershell
# Direct quick scan
node main.js --target http://localhost:3000 --mode quick

# Direct deep scan with auto form auth (pass secret via env var, never on CLI)
$env:ZAP_AGENT_USER = "admin"
$env:ZAP_AGENT_PASS = "your-password"
node main.js --target http://localhost:3000 --mode deep --auth auto --login-url http://localhost:3000/login --pass-env ZAP_AGENT_PASS

# Rebuild HTML / Markdown / JSON reports from an existing scan folder without re-scanning
node generate-report.js --scan <scan_id>
node generate-report.js --xml .\logs\scans\<scan_id>\zap-report.xml
```

---

## Security Controls (`utils/guard/`)
- **`target-guard.js`**: Enforces `http`/`https` schemes, blocks embedded URL credentials (`user:pass@host`), blocks cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`) unconditionally, blocks private LAN IPs unless `--allow-private` is specified, validates DNS resolution against rebinding, and pins redirects/form posts/API discovery to the target origin.
- **`masking.js`**: Redacts passwords, tokens, cookies, and `Authorization` headers across terminal output, `auth.log`, `audit-chain.jsonl`, and `metadata.json`.
- **`log-chain.js`**: Appends SHA-256 hash-chained events (`audit-chain.jsonl`) with `verifyLogChain()` tamper verification.
- **`safe-spawn.js`**: Executes all subprocesses with `shell: false`, argument arrays, minimal allow-listed environment, and output caps.
- **`ai-guard.js`**: Wraps scanner payloads in `<UNTRUSTED_SCANNER_EVIDENCE>` boundaries, requires concrete evidence before allowing `Confirmed`, and validates AI JSON output fields.
