# WhiteHat Agency (RedTime)

A Dark & Red authorized passive website security audit portal built with React, TypeScript, Express, Node 22 built-in SQLite (`node:sqlite`), Gemini (`@google/genai`), and configurable USDT (TRC20) payment verification.

## Features

- **Permission-First Security Workflow & Scope Allowlist**: Separates technical **domain ownership verification** (live DNS TXT or `/.well-known/whitehat-agency.txt`) from explicit **testing scope authorization**, reinforced by a persistent **Scope Allowlist** supporting domains, IPv4, IPv6, and IPv4 CIDRs with per-rule expiration, active-check toggles, and instant revocation.
- **OWASP ZAP Baseline & Safe Passive Scanner (`server/scanner.ts`)**:
  - DNS resolution checks with IP-pinned sockets blocking loopback, RFC1918, CGNAT, link-local metadata, IPv4-mapped/NAT64/6to4 IPv6, non-standard ports, and off-scope redirects.
  - Inspects HTTPS/TLS protocol & certificate expiry, HTTP->HTTPS redirects, core HTTP security headers (`HSTS`, `CSP`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `COOP`, `CORP`), cookies, CORS, SPF/DMARC/CAA (with parent organizational domain fallback), `security.txt`, `/sitemap.xml`, SRI, `target="_blank"`, and POST form CSRF hints.
  - Runs built-in OWASP ZAP Baseline-equivalent passive rules on every scan and optionally invokes `zap-baseline.py` when `ENABLE_EXTERNAL_ZAP=true` (falling back transparently when the external CLI binary is not installed).
- **Safe Non-Destructive Active Validation (`server/activeValidator.ts`)**:
  - Strictly gated behind both allowlist authorization and `allowSafeActiveChecks=true`.
  - Runs read-only `GET`/`HEAD`/`OPTIONS`/harmless `TRACE` checks, untrusted & `null` CORS origin reflection checks, signature-verified config/VCS/OpenAPI path checks with HTML soft-404 suppression, unauthenticated debug/export API checks, benign `?id=wh_non_numeric` verbose stack-trace checks, alphanumeric `?q=WHPROBE7391SAFE` reflection hygiene checks, and auth header (`Cache-Control: no-store`, `RateLimit-*`) inspections.
  - Never sends SQLi/XSS exploit payloads, brute-force logins, DoS floods, or state-changing requests.
- **Dedicated Local Security Test Laboratory (`server/lab.ts`)**:
  - Spins up isolated loopback-only (`127.0.0.1` ephemeral port) vulnerable applications (`ShopPulse Educational Storefront` and `AuthVault API Gateway`) in the Admin Console with live `Vulnerable`, `Partial`, and `Hardened` posture switching and live re-test verification.
  - External orders and public scans remain strictly blocked from targeting loopback or private IPs.
- **Telemetry-Grounded AI Analysis (`server/aiAudit.ts`)**:
  - Uses Gemini (`gemini-4-hydrogen`) with 30s timeouts and transient retry handling.
  - Every finding carries **severity, confidence, affected component, remediation guidance, and verification status**, verified server-side against real observed telemetry (`verifyFindingsAgainstTelemetry`); unsupported claims (e.g., fabricated SQLi/RCE/CVEs) are rejected before saving or reporting.
- **Manual + Optional TronGrid USDT (TRC20) Verification (`server/paymentVerifier.ts`)**:
  - Supports manual admin confirmation out of the box or live on-chain TronGrid verification (`TRON_AUTO_VERIFY=true`) checking USDT contract Transfer logs, confirmation block, recipient wallet, and micro-USDT amount.
  - Enforces full TRON Base58Check (`0x41` + double-SHA256) address validation and SQLite atomic TXID uniqueness locks.
- **Immutable Remediation & Independent Re-Testing**:
  - Preserves complete history across multiple paid remediation packages (`order.remediations[]`).
  - Re-tests validate each prior finding independently (`resolved` vs `unresolved`) using newly collected passive and active scan telemetry.
- **SQLite Persistence & Clean Project ZIP Export**:
  - Backed by Node 22 `node:sqlite` in WAL mode with schema migrations (`001_initial_schema`, `002_scope_allowlist`), legacy JSON auto-migration, fail-closed corruption detection, and persistent logout token revocation.
  - Authenticated admin ZIP export (`WhiteHat-Agency-RedTime-Fixed.zip`) excludes `.env*` secrets, database files, keys, logs, and customer data.

---

## Requirements

- **Node.js `>= 22.14.0`** (tested on Node `v22.23.5` for built-in `node:sqlite` and native `.ts` execution)
- **npm** (or Bun for dependency management)

---

## Environment Configuration

Copy `.env.example` to `.env` for local configuration (never commit `.env`):

| Variable | Required In Production | Description |
|---|---|---|
| `SESSION_SECRET` | **Yes** (32+ random chars) | HMAC secret for signing admin Bearer session tokens |
| `ADMIN_PASSCODE` | **Yes** (12+ strong chars) | Administrator login password (disables first-run UI claim) |
| `ADMIN_CLAIM_TOKEN` | No | Optional one-time token protecting first-run claim in dev/staging |
| `GEMINI_API_KEY` | For AI audits | Server-side Google Gemini API key |
| `SQLITE_DB_PATH` | No | SQLite file path (defaults to `data/store.sqlite`) |
| `TRON_WALLET_ADDRESS` | Recommended | Initial TRON Base58Check (`T...`) receiving wallet |
| `TRON_AUTO_VERIFY` | No | Set to `true` to verify TXIDs against TronGrid automatically |
| `TRON_NETWORK` | No | `mainnet` (default), `nile`, or `shasta` |
| `TRONGRID_BASE_URL` | No | Custom TRON FullNode / TronGrid URL |
| `TRONGRID_API_KEY` | No | Optional `TRON-PRO-API-KEY` header value |
| `RESEND_API_KEY` & `MAIL_FROM` | No | Optional transactional email delivery via Resend |
| `NOTIFICATION_WEBHOOK_URL` | No | Optional `https://` webhook for order event notifications |
| `ENABLE_EXTERNAL_ZAP` | No | Set to `true` to invoke external `zap-baseline.py` when installed |
| `ZAP_BASELINE_CMD` | No | Optional path/binary name for `zap-baseline.py` |
| `PORT` | No | HTTP server port (defaults to `3000`) |

---

## Running Locally & In Production

### Development
```bash
npm install
npm run dev
```
The server starts Vite middleware + Express API on `http://localhost:3000`.

In non-production mode when `ADMIN_PASSCODE` is unset, visit the **Admin Console** tab to claim the initial administrator password (one-time `scrypt` setup protected by optional `ADMIN_CLAIM_TOKEN`).

### Production
```bash
npm run build
NODE_ENV=production \
SESSION_SECRET="$(openssl rand -hex 32)" \
ADMIN_PASSCODE="YourStrongAdminPasscode!2026" \
GEMINI_API_KEY="your-gemini-key" \
npm start
```
In `NODE_ENV=production`, `server.ts` refuses to start unless `SESSION_SECRET`, `ADMIN_PASSCODE`, and `dist/index.html` are valid.

---

## Verification & Tests

```bash
npm test          # Runs tests/security.test.ts (16 security, allowlist, active validation, lab, SQLite & TRON suites)
npm run lint      # Runs tsc --noEmit
npm run build     # Builds production frontend assets into dist/
```

Check server health at `GET /api/health` (`200 OK` when SQLite integrity is healthy, `503 Service Unavailable` if corrupted).
