# Changelog

All notable security, persistence, verification, and UI updates for **WhiteHat Agency (RedTime)** are documented in this file.

## [Authorized Scope Allowlist, Safe Active Validation & Local Security Lab Upgrade]

### Scope Allowlist & Dual-Layer Authorization
- **Scope Allowlist (`server/security.ts`, `server/scanner.ts`, `server/store.ts`, `server/app.ts`)**:
  - Added SQLite migration `002_scope_allowlist` creating persistent `scope_allowlist` rules for authorized `domain`, `ipv4`, `ipv6`, and `cidr` (IPv4 CIDR) targets with `verifiedOwnership`, `testingAuthorized`, `allowSafeActiveChecks`, `active`, and optional ISO expiration timestamps.
  - Added `GET /api/admin/allowlist`, `POST /api/admin/allowlist`, `PATCH /api/admin/allowlist/:id`, and `DELETE /api/admin/allowlist/:id`.
  - Automatically registers verified targets in the Scope Allowlist upon dual authorization grant (`verify-authorization` / `admin/orders`), and enforces `assertTargetAllowedByAllowlist` before executing initial scans, safe active validation, or re-tests (failing closed with HTTP `403` when revoked or expired).

### Safe Non-Destructive Active Validation & OWASP ZAP Baseline Integration
- **Safe Active Validator (`server/activeValidator.ts`)**:
  - Runs strictly read-only, non-destructive validation probes (`GET`, `HEAD`, `OPTIONS`, single harmless `TRACE`) gated by `allowSafeActiveChecks=true` and allowlist enforcement.
  - Detects active HTTP `TRACE` reflection, arbitrary untrusted `Origin` and `Origin: null` CORS reflection + `Access-Control-Allow-Credentials`, signature-verified exposed paths (`/.git/HEAD`, `/.env`, `/openapi.json`, `/actuator/env`) with HTML soft-404 suppression, unauthenticated sensitive API/debug endpoints (`/api/debug/config`, `/api/v1/users/export`), verbose internal error stack traces (`?id=wh_non_numeric`), alphanumeric query reflection hygiene (`?q=WHPROBE7391SAFE`), and authentication header gaps (`Cache-Control: no-store`, `RateLimit-*`).
- **OWASP ZAP Baseline Integration (`server/scanner.ts`)**:
  - Expanded built-in passive inspection (`Cross-Origin-Resource-Policy`, `Cache-Control`, `/sitemap.xml`, third-party `<script>` without SRI, `target="_blank"` missing `noopener`, POST form CSRF hints, internal link discovery).
  - Added `runExternalZapBaselineIfEnabled` supporting `ENABLE_EXTERNAL_ZAP=true` (`zap-baseline.py`) with truthful fallback to `'builtin_zap_baseline_equivalent'` when no ZAP CLI binary is installed in the runtime.
- **Evidence-Grounded Report Metadata (`server/aiAudit.ts`, `server/security.ts`, `server/store.ts`)**:
  - Expanded `OBSERVED_CONTROL_KEYS` from 20 to 32 verifiable passive/active controls and attached `confidence`, `affectedComponent`, `verificationStatus`, and `assessmentMode` to findings and `.txt` report exports.

### Dedicated Local Security Test Laboratory
- **Isolated Loopback Lab Engine (`server/lab.ts`, `server/app.ts`, `server.ts`)**:
  - Implemented `LocalSecurityLab` running isolated localhost-only (`127.0.0.1` ephemeral port `0`) intentionally vulnerable applications: `lab_webapp` (`ShopPulse Educational Storefront`) and `lab_api` (`AuthVault API Gateway`).
  - Added live posture switching (`vulnerable` / `partial` / `hardened`) and admin-only lab management/testing routes (`/api/admin/lab`, `/api/admin/lab/start`, `/api/admin/lab/stop`, `/api/admin/lab/profile`, `/api/admin/lab/scan`, `/api/admin/lab/retest`).
  - Preserved strict external SSRF restrictions so external `/api/orders` and external scans continue rejecting `127.0.0.1` and private IPs.
- **Admin UI & Verification Suite (`src/App.tsx`, `src/api.ts`, `src/types.ts`, `tests/security.test.ts`)**:
  - Added Assessment Mode selector, Safe Active Validation toggles, `Scope Allowlist` console tab, and `Security Lab` interactive test/re-test console tab in the Dark & Red UI.
  - Expanded automated test suite from 13 to 16 integration tests verifying allowlist enforcement, safe active validation + soft-404 suppression, and full Local Lab scan -> partial remediation -> hardened re-test lifecycle.

## [Hardened Production Release]

### Persistence & Database
- **Migrated storage to SQLite (`server/store.ts`)**: Replaced `data/store.json` serialization with Node 22 built-in `node:sqlite` (`DatabaseSync`), enabling `WAL` mode, `foreign_keys = ON`, `synchronous = NORMAL`, and `schema_migrations` versioning (`001_initial_schema`).
- **Automatic Legacy Migration**: Added non-destructive startup migration from legacy `.json` stores into `.sqlite`.
- **Fail-Closed Corruption Protection**: Added SQLite `PRAGMA integrity_check` and malformed JSON lockouts so corrupted databases lock `/api/*` with HTTP `503` without ever resetting data or allowing admin re-claim.
- **Concurrency & Replay Locks**: Added atomic SQLite `claimAdminOnce()` (`BEGIN IMMEDIATE`) and `registerTxidAtomic()` (`used_txids` primary key) to eliminate TOCTOU race conditions.

### Authentication & Environment Hardening
- **Production Boot Guard (`server.ts`, `server/security.ts`)**: Added `validateProductionEnv()` requiring strong `ADMIN_PASSCODE` (>=12 chars) and random `SESSION_SECRET` (>=32 chars) in `NODE_ENV=production`.
- **Persistent Token Revocation**: Added `revoked_tokens` table so logged-out admin Bearer tokens remain revoked across server restarts.
- **Claim Setup Gate**: Added optional `ADMIN_CLAIM_TOKEN` support for protecting initial dev/staging admin claims.
- **Health Endpoint**: Added `GET /api/health` reporting SQLite readiness and failing closed with `503` on database corruption.

### Payment & TRON TRC20 Verification
- **Real TRON Base58Check Validation (`server/security.ts`)**: Added full Base58 decode + `0x41` prefix + double-SHA256 checksum validation (`validateTronAddress`, `tronBase58ToHex`, `tronHexToBase58`).
- **TronGrid TRC20 Verifier (`server/paymentVerifier.ts`)**: Added configurable on-chain USDT verification (`mainnet`, `nile`, `shasta`) checking transaction success, confirmed block finality, USDT contract Transfer logs, recipient wallet, and micro-USDT amount.
- **Manual + Auto Audit Trail**: Added `POST /api/admin/orders/:id/verify-txid` and `POST /api/admin/orders/:id/remediation/verify-txid` endpoints, tracking `verificationMethod` (`blockchain_auto` vs `admin_manual`) and `paymentVerification` metadata on orders and remediations.

### Passive Scanner & AI Grounding
- **Scanner Hardening (`server/scanner.ts`)**:
  - Updated `resolveAndVerifyPublicIp` to check every resolved DNS record for blocked IPs before preferring IPv4 on dual-stack hosts.
  - Enforced scope containment (`isHostnameInScope`) on HTTP->HTTPS redirect probes.
  - Added organizational parent DNS fallback (`getDnsDomainCandidates`) for SPF/DMARC/CAA lookups and recorded `dns.checkedDomain`.
  - Added `SameSite=None` without `Secure` cookie detection, `Access-Control-Allow-Origin: null` detection, attribute-order-independent `<meta>` parsing, and explicit `socket.destroy()` TLS cleanup.
- **AI Audit Hardening (`server/aiAudit.ts`)**:
  - Added `callWithTimeoutAndRetry` (30s timeout, exponential backoff for transient errors, `AIza...` secret scrubbing).
  - Updated `@google/genai` version constraint in `package.json` to `^2.32.0`.
  - Enforced strict telemetry-backed finding validation, deterministic passed-control lists, risk rating calibration, and per-finding independent retest verification.

### Notifications, Frontend UI & Clean Packaging
- **Mailer Integration (`server/mailer.ts`)**: Added optional Resend API and HTTPS webhook dispatchers with truthful `queued_no_mail_provider` state reporting.
- **UI Upgrades (`src/App.tsx`, `src/api.ts`, `src/types.ts`)**: Preserved the Dark & Red theme while adding auto-logout on HTTP `401`, optional `claimToken` prompt, **Verify TXID on TRON** admin controls, on-chain payment verification details, accurate mail status copy, and `WhiteHat-Agency-RedTime-Fixed.zip` download trigger.
- **ZIP Export Hygiene (`server/app.ts`)**: Expanded `buildCleanProjectZipBuffer` exclusions (`*.sqlite*`, `*.db*`, `*.zip`, `.env*` except `.env.example`, secrets, customer dumps) and added a build-time verification suite.
- **Expanded Tests (`tests/security.test.ts`)**: Expanded test coverage from 8 to 13 suites covering SQLite migrations/concurrency, TRON verification & checksums, AI resilience helpers, and scanner edge cases.
