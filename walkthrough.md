# Security Summary

**Reviewed Files**: 16 (`server.ts`, `server/app.ts`, `server/store.ts`, `server/security.ts`, `server/scanner.ts`, `server/activeValidator.ts`, `server/lab.ts`, `server/aiAudit.ts`, `server/paymentVerifier.ts`, `server/mailer.ts`, `src/App.tsx`, `src/api.ts`, `src/types.ts`, `package.json`, `.env.example`, `tests/security.test.ts`)
**Issues & Upgrades Resolved**: 20 (16 architectural/hardening controls + Scope Allowlist, Safe Active Validation engine, OWASP ZAP Baseline hook, and Dedicated Local Security Lab)

### Issues Resolved
| Area | File | Symbol / Section | What Was Happening | Impact | Status | How It Was Fixed |
|---|---|---|---|---|---|---|
| Missing Admin Authentication & Restart Token Persistence | `server/app.ts`, `server/store.ts`, `server/security.ts` | `verifyAppAdminToken`, `/api/admin/logout`, `revoked_tokens` | Initial prototype had no admin auth; later iterations stored revoked logout JTIs only in RAM so restarts allowed reuse of logged-out tokens. | Critical | Fixed | Replaced prototype with `ADMIN_PASSCODE` / one-time `scrypt` claim + HMAC Bearer auth, and persisted revoked JTIs in SQLite `revoked_tokens`. |
| Production Startup Without Secrets | `server.ts`, `server/security.ts` | `validateProductionEnv` | Server could boot with `NODE_ENV=production` using an ephemeral session secret and unclaimed first-run admin setup. | Critical | Fixed | `server.ts` enforces strong `ADMIN_PASSCODE` (>=12 chars) and random `SESSION_SECRET` (>=32 chars) in production and refuses boot otherwise. |
| JSON Concurrency & Duplicate TXID Races | `server/store.ts` | `PersistentStore`, `claimAdminOnce`, `registerTxidAtomic` | File-backed JSON lacked atomic transaction locks for concurrent admin claims or TXID replay checks. | High | Fixed | Migrated to Node 22 `node:sqlite` (`WAL`, `foreign_keys = ON`, `BEGIN IMMEDIATE`) with primary-key `used_txids` constraints and automatic legacy JSON migration. |
| Corrupted Store Silent Reset Risk | `server/store.ts`, `server/app.ts` | `isCorrupted`, `/api` guard | Corrupted database or store JSON could risk silent reset to empty state and admin takeover. | Critical | Fixed | `PersistentStore` checks JSON syntax and `PRAGMA integrity_check`; corruption triggers fail-closed HTTP `503` across all `/api/*` routes. |
| Missing On-Chain Verification & Weak Wallet Validation | `server/paymentVerifier.ts`, `server/security.ts` | `verifyTronTrc20Payment`, `tronBase58ToHex` | Wallet checks did not validate TRON `0x41` + double-SHA256 Base58Check checksums, and no on-chain TXID verifier existed. | High | Fixed | Added Base58Check checksum validation and optional TronGrid TRC20 USDT verifier (`mainnet`/`nile`/`shasta`) plus manual admin confirmation audit labels. |
| Order IDOR & Client Price/Status Manipulation | `server/app.ts` | `POST /api/orders`, `authorizeOrderViewer` | Untrusted clients could tamper with prices/statuses and access arbitrary order details. | Critical | Fixed | Server assigns `$15` fixed pricing, cryptographically random order IDs, SHA-256 hashed `clientToken`, and constant-time ownership checks. |
| Dual-Stack SSRF & Off-Scope Redirects | `server/scanner.ts` | `resolveAndVerifyPublicIp`, `inspectHttpToHttpsRedirect`, `safePublicFetch` | Partial DNS/redirect checks could miss non-public AAAA/A records or mark off-domain redirects as HTTPS upgrades. | High | Fixed | Validates ALL resolved DNS records before preferring IPv4, enforces `isHostnameInScope` across every fetch and redirect probe, and pins sockets to verified IPs. |
| Scope Allowlist & Authorized Safe Active Validation | `server/security.ts`, `server/scanner.ts`, `server/activeValidator.ts`, `server/app.ts` | `assertTargetAllowedByAllowlist`, `runSafeActiveValidation` | External targets needed persistent domain/IP/CIDR allowlist enforcement and safe, non-destructive active verification with HTML soft-404 suppression. | High | Implemented | Added SQLite `scope_allowlist` table + admin APIs + non-destructive active probes (`OPTIONS`/`TRACE`, CORS reflection, signature-verified config/VCS/OpenAPI checks, unauthenticated API checks, `?id=wh_non_numeric`, `?q=WHPROBE7391SAFE`, auth cache/rate-limit headers). |
| Dedicated Local Security Lab | `server/lab.ts`, `server/app.ts`, `src/App.tsx` | `LocalSecurityLab` | No safe isolated environment existed for interactive security testing and re-test verification demos. | Medium | Implemented | Built loopback-only (`127.0.0.1`, port `0`) `lab_webapp` and `lab_api` apps with live `vulnerable`/`partial`/`hardened` switches while keeping external `/api/orders` closed to loopback IPs. |
| DNS False Positives & HTML/Cookie Parsing Gaps | `server/scanner.ts`, `server/aiAudit.ts` | `getDnsDomainCandidates`, `parseSetCookies`, `extractHtmlPassiveSignals` | `www.` subdomains failed SPF/DMARC/CAA lookups, attribute-reordered `<meta>` and unquoted `<form>` were skipped, `SameSite=None` without `Secure` and `ACAO: null` were missed. | Medium | Fixed | Added organizational parent DNS fallback, full `<meta>` tag parsing, unquoted form matching, SRI/noopener/CSRF passive checks, `SameSite=None` without `Secure`, and `ACAO: null` detection. |
| AI Hallucinations, Optimistic Retests & Timeouts | `server/aiAudit.ts` | `verifyFindingsAgainstTelemetry`, `verifyRetestFindingsIndividually`, `callWithTimeoutAndRetry` | Unbounded LLM calls or fabricated vulnerabilities/optimistic retests could corrupt audit reports. | High | Fixed | Added 30s timeout + retry + `AIza...` scrubbing, telemetry cross-checking across 32 controls (`confidence`, `affectedComponent`, `verificationStatus`), and per-finding retest evidence verification. |
| Unverified Authorization & Report/ZIP Data Leaks | `server/app.ts`, `server/security.ts` | `executeAuthorizedAudit`, `buildCleanProjectZipBuffer`, `formatSafeReportText` | Reports/scans could run without separated ownership + scope proof; exports risked leaking `.env`, DBs, keys, or customer records. | High | Fixed | Separated DNS/well-known ownership from scope authorization, preserved immutable remediation history, sanitized `.txt` exports, and excluded runtime/secret files from ZIP exports. |

### Safeguards Verified
| Area | File | How It's Protected |
|---|---|---|
| Admin Auth & Production Gate | `server.ts`, `server/app.ts`, `server/security.ts` | Production env validation (`SESSION_SECRET`, `ADMIN_PASSCODE`), `scrypt` hashed claim with optional `ADMIN_CLAIM_TOKEN`, rate limiters, persistent SQLite revocation. |
| ACID Persistence & Replay Defense | `server/store.ts` | SQLite `WAL` mode, `BEGIN IMMEDIATE` claim lock, `used_txids` primary key, `PRAGMA integrity_check` fail-closed gate, `002_scope_allowlist` schema migration. |
| Scope Allowlist & Active Boundaries | `server/security.ts`, `server/scanner.ts`, `server/activeValidator.ts` | Explicit domain/IPv4/IPv6/CIDR allowlist enforcement before scans/re-tests, non-destructive read-only active validation, soft-404 rejection, and isolated `127.0.0.1` Local Lab bounds. |
| Payment Integrity | `server/paymentVerifier.ts`, `server/security.ts` | TRON double-SHA256 Base58Check validation (`0x41`), configurable TronGrid TRC20 USDT log verifier, manual fallback. |
| Scanner & AI Grounding | `server/scanner.ts`, `server/aiAudit.ts` | All-record DNS validation, pinned sockets, hostname scope checks, telemetry cross-verification stripping hallucinated findings, per-finding retests, built-in ZAP-equivalent passive rules + optional `zap-baseline.py` integration. |
| Clean Export Hygiene | `server/app.ts` | `buildCleanProjectZipBuffer` excludes `.env*` (except `.env.example`), `.sqlite*`, `.db*`, `data/`, `node_modules/`, `dist/`, `public/`, `*.key`, `*.zip`, customer data. |

### Remaining Limitations Requiring External Configuration
- **External OWASP ZAP CLI (`zap-baseline.py`)**: Container environments without `zap-baseline.py` or `docker` execute the built-in ZAP-Baseline-equivalent passive rules (`builtin_zap_baseline_equivalent`). Set `ENABLE_EXTERNAL_ZAP=true` on a host with `zap-baseline.py` installed to attach CLI ZAP alert counts.
- **Live Blockchain Verification**: Requires setting `TRON_AUTO_VERIFY=true` (and optional `TRONGRID_API_KEY`) for mainnet/testnet RPC calls; otherwise verification operates in manual admin review mode.
- **Transactional Email / Webhook Dispatch**: Requires `RESEND_API_KEY` + `MAIL_FROM` or `NOTIFICATION_WEBHOOK_URL` (`https://`); otherwise notifications remain queued in SQLite (`queued_no_mail_provider`).
- **Gemini AI Audits**: Requires a valid `GEMINI_API_KEY` environment secret to run live LLM audit summaries.

## PoC Verification

### Unauthenticated Admin Access & Persistent Logout Revocation
#### Summary
| Field | Value |
|---|---|
| Issue Type | Missing Authentication & Session Revocation Bypass |
| Impact | Critical |
| Affected File | `server/app.ts`, `server/store.ts`, `server/security.ts` |
| Test Scenario | `GET /api/admin/orders` unauthenticated; `POST /api/admin/logout` followed by token reuse after SQLite store restart |

#### How It Was Fixed
`requireAdmin` checks HMAC signature validity via `verifyAdminToken` AND checks `store.isTokenRevoked(payload.jti, Date.now())` backed by the SQLite `revoked_tokens` table, while `validateProductionEnv()` blocks production startup without strong `SESSION_SECRET` and `ADMIN_PASSCODE`.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | `POST /api/admin/logout` executes with valid Bearer token | `revokeAdminToken` + `store.recordRevokedToken(jti, exp)` writes row into SQLite `revoked_tokens` |
| 2 | Subsequent request (even on a new `createApp` / SQLite handle) presents the same Bearer token | `verifyAppAdminToken` queries `store.isTokenRevoked(jti, now)` -> returns `null` |
| 3 | `requireAdmin` handles `null` payload | Returns HTTP `401 Unauthorized` |

#### Conclusion
**Fix Verified** — Logged-out admin tokens cannot be replayed even after process restart, and unauthenticated requests fail closed with `401`.

---

### SSRF, Dual-Stack DNS Rebinding & Out-of-Scope Redirects
#### Summary
| Field | Value |
|---|---|
| Issue Type | SSRF & Scope Boundary Bypass |
| Impact | High |
| Affected File | `server/scanner.ts`, `server/security.ts` |
| Test Scenario | IPv6 loopback/NAT64/6to4/mapped URLs, dual-stack private AAAA record alongside public IPv4, HTTP redirect to external domain |

#### How It Was Fixed
`resolveAndVerifyPublicIp` loops through ALL returned DNS records and throws on any blocked IP before selecting an address; `safePublicFetch` and `inspectHttpToHttpsRedirect` reject non-HTTP(S) schemes, non-standard ports, private/link-local IPs, and hostnames failing `isHostnameInScope`.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | `resolveAndVerifyPublicIp` receives `[ { address: '93.184.216.34', family: 4 }, { address: '::1', family: 6 } ]` | Loops over every record; calls `isBlockedIp('::1')` -> `true` |
| 2 | Throws restricted non-public address error | Connection aborted before socket creation |
| 3 | Redirect probe returns `302 Location: https://evil.example/` for scope `example.com` | `isHostnameInScope('evil.example', 'example.com')` returns `false` -> blocked |

#### Conclusion
**Fix Verified** — Private IPs, dual-stack private DNS answers, and cross-domain redirects are rejected before touching external hosts.

---

### Atomic TXID Replay Lock, TRON Verification & Hallucination Filtering
#### Summary
| Field | Value |
|---|---|
| Issue Type | Payment Replay, Fake Settlement & AI Fabrication |
| Impact | Critical |
| Affected File | `server/store.ts`, `server/paymentVerifier.ts`, `server/aiAudit.ts`, `server/app.ts` |
| Test Scenario | Concurrent TXID submission on two orders, wrong-wallet/underpaid TRON mock TX, injected SQLi finding, partial remediation retest |

#### How It Was Fixed
`registerTxidAtomic` inserts into SQLite primary-keyed `used_txids`; `verifyTronTrc20Payment` checks USDT TRC20 Transfer events and decoded Base58Check recipient/amount; `verifyFindingsAgainstTelemetry` discards unobservable/fabricated findings; `verifyRetestFindingsIndividually` proves each finding against fresh telemetry.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Duplicate TXID submitted across orders or remediations | `registerTxidAtomic` fails `PRIMARY KEY` constraint -> HTTP `409 Conflict` |
| 2 | AI response contains `WH-FAKE-01` (SQLi) alongside real `missing_csp` | `verifyFindingsAgainstTelemetry` strips `WH-FAKE-01` into `rejectedHallucinations` |
| 3 | Partial fix deploys CSP but leaves HSTS missing | `verifyRetestFindingsIndividually` marks CSP `resolved` and HSTS `unresolved` |

#### Conclusion
**Fix Verified** — Duplicate TXIDs are atomically blocked, TRON parameters are cryptographically checked, AI cannot fabricate findings, and retests cannot mark unfixed controls resolved.
