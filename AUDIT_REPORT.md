# WhiteHat Agency (RedTime) — Security Audit, Repair & Production Hardening Report

## 1. Executive Summary

This report documents the full-stack security audit, architectural upgrade, bug remediation, and production hardening completed on the **WhiteHat Agency / RedTime** platform.

What began as an unauthenticated client-side HTML prototype has been audited end-to-end and hardened into a TypeScript + Express + SQLite (`node:sqlite`) full-stack application with:
- Cryptographically verified administrator authentication, persistent token revocation, and strict production startup guards.
- ACID SQLite persistence with automatic legacy JSON migration, fail-closed corruption detection, atomic TXID uniqueness locking, and append-only audit logging.
- Optional real TronGrid USDT (TRC20) blockchain transaction verification paired with strict Base58Check (`0x41` + double-SHA256) TRON wallet validation and manual admin fallback.
- SSRF-hardened, IP-pinned passive security scanner with explicit separation between **domain ownership verification** and **testing scope authorization**.
- Grounded Gemini AI audit analysis and per-finding re-test verification that strips hallucinated or out-of-scope claims against real observed telemetry.
- Immutable multi-package remediation history preserving every payment, TXID, status transition, and completion summary.
- Sanitized source export (`WhiteHat-Agency-RedTime-Fixed.zip`) excluding `.env*` secrets, database files, keys, customer data, and runtime directories.

---

## 2. Inspected Architecture

| Layer | File(s) | Responsibility |
|---|---|---|
| Entry & Lifecycle | `server.ts` | Production env gate (`validateProductionEnv`), `dist/index.html` verification, Vite dev middleware, graceful `SIGTERM`/`SIGINT` HTTP, Local Lab & SQLite shutdown |
| HTTP API & Middleware | `server/app.ts` | Express routes, rate limiters, Origin mutation checks, CSP & security headers, legacy asset blocking, Scope Allowlist & Local Lab endpoints, ZIP builder (`buildCleanProjectZipBuffer`) |
| Persistence Engine | `server/store.ts` | Node 22 built-in `node:sqlite` (`WAL`, `foreign_keys = ON`), migrations (`001_initial_schema`, `002_scope_allowlist`), legacy `.json` migration, fail-closed integrity checks, atomic TXID & admin claim locking |
| Security Primitives | `server/security.ts` | `scrypt` hashing, HMAC Bearer signing/revocation, IPv4/IPv6/CIDR SSRF & allowlist matchers, TRON Base58Check decoding, password policy, production config validation, safe `.txt` report formatter |
| Passive Scanner | `server/scanner.ts` | Pinned-IP HTTP/HTTPS fetches, redirect scope & allowlist containment, TLS cert/protocol inspection, DNS TXT/DMARC/CAA lookup, cookie & HTML signal checks (SRI, `noopener`, CSRF hints), built-in ZAP-equivalent passive rules & optional `zap-baseline.py` hook |
| Safe Active Validator | `server/activeValidator.ts` | Strictly non-destructive read-only `GET`/`HEAD`/`OPTIONS`/harmless `TRACE` checks for allowlisted & active-authorized targets (`CORS` reflection, signature-verified config/VCS/OpenAPI paths with soft-404 suppression, unauthenticated APIs, verbose errors, alphanumeric reflection, auth cache/ratelimit headers) |
| Dedicated Local Lab | `server/lab.ts` | Isolated loopback-only (`127.0.0.1`, port `0`) intentionally vulnerable storefront & API gateway (`lab_webapp`, `lab_api`) with live `vulnerable`/`partial`/`hardened` toggles for safe educational scans and re-tests |
| AI Auditor | `server/aiAudit.ts` | Gemini `@google/genai` integration with 30s timeout/retry, key redaction, prompt data sanitization, strict telemetry grounding across 32 controls (`confidence`, `affectedComponent`, `verificationStatus`), deterministic report generator, and per-finding retest verification |
| Blockchain Verifier | `server/paymentVerifier.ts` | Configurable TronGrid client (`mainnet`/`nile`/`shasta`) verifying USDT TRC20 contract (`TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t`), confirmed block, Base58Check recipient, and micro-USDT amount |
| Notification Mailer | `server/mailer.ts` | Resend HTTPS API & signed-URL HTTPS webhook dispatcher with truthful `queued_no_mail_provider` fallback |
| Frontend SPA | `src/App.tsx`, `src/api.ts`, `src/types.ts` | Dark & Red (`#070709` / `#DC2626`) client/admin portal, assessment mode selector, Scope Allowlist console, Local Security Lab console, `401` auto-logout, TronGrid verification triggers, full remediation history UI |

---

## 3. Audit Findings & Implemented Fixes

### Critical & High Severity Findings

| ID | Severity | Component | Vulnerability / Defect Identified | Fix Implemented |
|---|---|---|---|---|
| **RT-01** | **Critical** | `server/store.ts` | **JSON File Persistence & Race Conditions**: Single-file JSON persistence risked torn writes, race conditions on concurrent admin claims or TXID submissions, and lacked relational constraints. | Migrated to ACID SQLite (`node:sqlite` `DatabaseSync` with `WAL` mode, `foreign_keys = ON`, `busy_timeout = 5000`), schema versioning (`schema_migrations`), `BEGIN IMMEDIATE` `claimAdminOnce()`, and primary-key locked `used_txids` table (`registerTxidAtomic()`). |
| **RT-02** | **Critical** | `server/security.ts`, `server/app.ts`, `server.ts` | **Weak Production Session Fallback & Unchecked Env**: When `SESSION_SECRET` or `ADMIN_PASSCODE` was omitted in production, the server could fall back to an unauthenticated first-run claim UI and ephemeral session secret. | Added `validateProductionEnv()` enforced at startup in `server.ts` (`NODE_ENV=production` refuses boot without >=32 char random `SESSION_SECRET` and >=12 char strong `ADMIN_PASSCODE`); added optional `ADMIN_CLAIM_TOKEN` gate for dev/staging claims. |
| **RT-03** | **Critical** | `server/security.ts`, `server/app.ts` | **Admin Session Revocation Lost on Restart**: `revokedTokenJtis` existed only in process memory; server restarts re-accepted logged-out admin Bearer tokens until expiry. | Added persistent `revoked_tokens` table in `server/store.ts`, wired `recordRevokedToken` and `isTokenRevoked` into `POST /api/admin/logout` and `verifyAppAdminToken()`. |
| **RT-04** | **High** | `server/paymentVerifier.ts`, `server/app.ts`, `server/security.ts` | **Absence of Blockchain Verification & Loose TRON Address Check**: Wallet validator only checked Base58 characters without verifying TRON's `0x41` prefix and double-SHA256 checksum; no on-chain TXID lookup existed. | Implemented real TRON Base58Check validation (`tronBase58ToHex` / `tronHexToBase58`) and real configurable TronGrid verifier (`verifyTronTrc20Payment`) checking TX success, block confirmation, TRC20 Transfer logs, USDT contract, recipient, and amount; kept manual admin fallback & explicit `verificationMethod` labeling. |
| **RT-05** | **High** | `server/store.ts`, `server/app.ts` | **Silent Store Reset Risk / Corrupt DB Handling**: Corrupted store recovery had to guarantee zero silent resets and zero unauthorized admin re-claim across both legacy JSON and SQLite files. | `PersistentStore` checks JSON syntax and `PRAGMA integrity_check`; corruption sets `corrupted = true`, throws on `save()`, and Express middleware fails closed with HTTP `503` across all `/api/*` endpoints. |
| **RT-06** | **High** | `server/scanner.ts` | **Dual-Stack SSRF Partial Check & Off-Scope HTTP->HTTPS Redirect**: `resolveAndVerifyPublicIp` needed to check *every* returned DNS record before picking IPv4; `inspectHttpToHttpsRedirect` previously checked `Location` scheme without validating target hostname scope (`isHostnameInScope`). | `resolveAndVerifyPublicIp` rejects resolution if *any* A/AAAA record is non-public before preferring IPv4; `inspectHttpToHttpsRedirect` requires both `https:` scheme AND `isHostnameInScope(nextCheck.hostname, authorizedHostname)`. |
| **RT-07** | **High** | `server/aiAudit.ts`, `server/app.ts` | **Unbounded AI Timeouts & Risk of Hallucinated Findings / Optimistic Retests**: Long hangs or ungrounded LLM output could misreport unverified vulnerabilities or falsely mark unpatched findings resolved. | Added `callWithTimeoutAndRetry` (30s timeout, bounded backoff, `AIza...` scrubbing), prompt untrusted-data framing (`sanitizeTelemetryStringsForPrompt`), strict telemetry cross-checking (`verifyFindingsAgainstTelemetry`), deterministic `buildVerifiedPassedControls`, calibrated risk ratings, and per-finding `verifyRetestFindingsIndividually`. |

### Medium & Low Severity Findings

| ID | Severity | Component | Vulnerability / Defect Identified | Fix Implemented |
|---|---|---|---|---|
| **RT-08** | **Medium** | `server/scanner.ts` | **False-Positive DNS Checks on `www.` Subdomains**: Scanning `https://www.example.com` checked SPF/DMARC/CAA strictly on `www.example.com`, falsely flagging missing records published at `example.com`. | Added `getDnsDomainCandidates` parent organizational fallback (`www.example.com` -> `example.com`) and recorded `dns.checkedDomain`. |
| **RT-09** | **Medium** | `server/scanner.ts`, `server/aiAudit.ts` | **Cookie & CORS Edge-Case Gaps**: `SameSite=None` without `Secure` wasn't flagged separately, and `Access-Control-Allow-Origin: null` bypassed weak CORS checks. Also TLS sockets were ended without explicit `destroy()`. | `parseSetCookies` flags `sameSiteNoneWithoutSecure` and counts `totalCookiesObserved`; `extractObservedWeaknesses` flags `Access-Control-Allow-Origin: null`; `inspectTls` calls `socket.destroy()`. |
| **RT-10** | **Medium** | `server/scanner.ts` | **HTML Regex Attribute Ordering & Unquoted Form Actions**: `<meta content="..." name="generator">` (content before name) and unquoted `<form action=http://...>` were missed. | Replaced with tag-level attribute inspection (`metaTagRegex`) and quoted/unquoted action/src matching. |
| **RT-11** | **Medium** | `server/app.ts`, `src/App.tsx`, `server/mailer.ts` | **Unclear Mail Configuration State & Stale 401 Client Sessions**: UI implied queued emails would be sent even without mail config; expired admin tokens remained in React state until reload. | Added `server/mailer.ts` (Resend / HTTPS webhook) + `config.mailConfigured` UI notice; `src/api.ts` detects HTTP `401` via `ApiError` and invokes auto-logout callback cleanly. |
| **RT-12** | **Low** | `package.json`, `.gitignore`, `.env.example` | **Constraint Drift & Missing Runtime Exclusions**: `package.json` listed `@google/genai` `^2.4.0` while using `gemini-4-hydrogen` (installed `2.32.0`), and `.gitignore` lacked `*.sqlite*`, `*.db*`, `logs/`, `tmp/`, `*.zip`. | Updated `@google/genai` range to `^2.32.0`, hardened `.gitignore`, documented all security/TRON/mail/ZAP env vars in `.env.example`, and excluded `.db*`/`.sqlite*`/`*.zip` from `buildCleanProjectZipBuffer`. |

---

## 4. Scanner Capability & Scope Classification

### Implemented & Working Passive + Safe Active Validation Controls
1. **Transport & Redirect Security**: HTTP->HTTPS redirect posture within scope (`isHostnameInScope`), final HTTPS enforcement, TLS protocol version (`TLSv1.2`/`TLSv1.3`), certificate validity/chain & days remaining (`inspectTls`).
2. **HTTP Security Headers**: `Strict-Transport-Security`, `Content-Security-Policy` (plus `'unsafe-inline'`, `'unsafe-eval'`, wildcard checks), `X-Content-Type-Options`, `X-Frame-Options` / `CSP frame-ancestors`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`.
3. **Cookies & CORS**: Per-cookie `HttpOnly`, `Secure`, `SameSite`, `SameSite=None` without `Secure`, permissive `Access-Control-Allow-Origin` (`*`, `null`), and (in active validation mode) untrusted/null Origin reflection + `Allow-Credentials`.
4. **DNS & Disclosure Controls**: `SPF`, `_dmarc` `DMARC`, `CAA` (with parent-domain resolution), `/.well-known/security.txt`, `/robots.txt`, `/sitemap.xml`.
5. **Passive HTML Hygiene**: Unencrypted `http://` `<form action>`, mixed-content `http://` `<script>`/`<iframe>`, third-party `<script>` missing Subresource Integrity (SRI), external `target="_blank"` missing `rel="noopener noreferrer"`, POST forms missing visible CSRF hints, server/generator banners.
6. **Safe Non-Destructive Active Validation (`allowSafeActiveChecks=true` + Scope Allowlist)**:
   - `OPTIONS` and harmless `TRACE` reflection check.
   - Read-only exposed path verification (`/.git/HEAD`, `/.env`, `/openapi.json`, `/actuator/env`) with HTML soft-404 rejection.
   - Unauthenticated sensitive API checks (`/api/debug/config`, `/api/v1/users/export`, and discovered API links).
   - Benign `?id=wh_non_numeric` verbose error stack-trace detection and alphanumeric `?q=WHPROBE7391SAFE` reflection hygiene detection.
   - Auth/login endpoint `Cache-Control: no-store` and `RateLimit-*` posture check.
7. **Domain Ownership Proof & Scope Allowlist**: Live DNS TXT / `/.well-known/whitehat-agency.txt` ownership proof separated from explicit testing authorization and enforced via a persistent Scope Allowlist (domains, IPv4, IPv6, IPv4 CIDRs).
8. **Dedicated Local Security Test Laboratory**: Isolated localhost (`127.0.0.1` ephemeral port) storefront and API gateway fixtures supporting live vulnerable -> partial -> hardened re-test verification.

### Intentionally Restricted By Design (Non-Destructive Policy)
- Destructive exploitation, SQLi/XSS attack payloads, credential brute-forcing, denial-of-service flooding, state modification, or off-scope scanning. External scanning continues to strictly reject loopback/RFC1918/private IP targets.

### External Configuration Required for Live Production Use
- **Admin & Session Security**: `SESSION_SECRET` (32+ random chars) and `ADMIN_PASSCODE` (12+ strong chars).
- **Gemini AI Audits**: `GEMINI_API_KEY` (valid server-side key).
- **External OWASP ZAP CLI (Optional)**: Set `ENABLE_EXTERNAL_ZAP=true` on a host/container where `zap-baseline.py` is installed. On environments without `zap-baseline.py` or `docker` (such as this container), scans transparently execute the built-in ZAP-Baseline-equivalent passive rules (`builtin_zap_baseline_equivalent`).
- **Live TRON Blockchain Verification**: Set `TRON_AUTO_VERIFY=true` and optionally `TRONGRID_API_KEY` + `TRON_WALLET_ADDRESS`. Without `TRON_AUTO_VERIFY=true`, TXID verification operates safely in manual admin review mode.
- **Transactional Notifications**: Set `RESEND_API_KEY` + `MAIL_FROM`, or `NOTIFICATION_WEBHOOK_URL` (`https://...`). Without these, notification events are recorded locally in SQLite with `deliveryState = "queued_no_mail_provider"`.

---

## 5. Verification Summary

- **Automated Security & Integration Suite (`npm test`)**: **16 / 16 tests passing** in `tests/security.test.ts` covering prototype isolation, admin claim/login/revocation/expiry, `ADMIN_CLAIM_TOKEN` gating, SSRF (IPv4/IPv6/ports/DNS rebinding/redirects/out-of-scope redirects/real pinned sockets), IDOR & server pricing, ownership vs testing-scope separation, AI hallucination rejection & telemetry grounding, per-finding retest verification, immutable multi-remediation history, corrupted JSON/SQLite fail-closed locks, wallet checksums, rate limiting, clean ZIP export, TronGrid USDT verifier, Scope Allowlist enforcement (domains/IPv4/IPv6/CIDRs + revocation), Safe Non-Destructive Active Validation with soft-404 suppression, and end-to-end Dedicated Local Security Lab scan -> partial -> hardened retest verification.
- **TypeScript & Bundle Checks**: `npm run lint` (`tsc --noEmit`) and `npm run build` (`vite build`) pass cleanly.
- **Native Runtime Verification**: `node server.ts` runs cleanly under Node 22 (`erasable` TypeScript) in both dev and built production modes.

---

## 6. Production Readiness Verdict

**Conditionally Production-Ready (Single-Node Hardened Deployment)**:
The codebase passes all architectural, access-control, SQLite persistence, SSRF/Scope Allowlist containment, safe active validation, local lab, AI grounding, and clean-packaging audits with fail-closed startup enforcement (`NODE_ENV=production`). Full live operation in production additionally requires supplying external deployment secrets and optional integrations (`SESSION_SECRET`, `ADMIN_PASSCODE`, `GEMINI_API_KEY`, persistent volume for `SQLITE_DB_PATH`, optional `TRON_AUTO_VERIFY`/`TRONGRID_API_KEY`, optional `RESEND_API_KEY`, and optional `ENABLE_EXTERNAL_ZAP` with `zap-baseline.py` installed if external ZAP output is desired) behind a TLS reverse proxy.
