import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import JSZip from 'jszip';
import { runSafeActiveValidation } from '../server/activeValidator.ts';
import {
  buildVerifiedPassedControls,
  calibrateOverallRiskRating,
  callWithTimeoutAndRetry,
  extractObservedWeaknesses,
  parseGeminiJsonResponse,
} from '../server/aiAudit.ts';
import { createApp } from '../server/app.ts';
import type { LocalSecurityLab } from '../server/lab.ts';
import { verifyTronTrc20Payment } from '../server/paymentVerifier.ts';
import {
  assertTargetAllowedByAllowlist,
  extractHtmlPassiveSignals,
  fetchSinglePinned,
  getDnsDomainCandidates,
  inspectHttpToHttpsRedirect,
  parseSetCookies,
  resolveAndVerifyPublicIp,
  runPassiveSecurityScan,
  safePublicFetch,
  type PassiveAuditTelemetry,
} from '../server/scanner.ts';
import {
  isBlockedIp,
  isHostnameInScope,
  isIpInIpv4Cidr,
  matchesAllowlistEntry,
  signAdminToken,
  tronBase58ToHex,
  validateAdminPasswordStrength,
  validateAllowlistPattern,
  validateProductionEnv,
  validateTronAddress,
  verifyAdminToken,
} from '../server/security.ts';
import { PersistentStore } from '../server/store.ts';

let server: http.Server;
let baseUrl = '';
let tempDir = '';

type ScanMode = 'baseline' | 'partial_csp_only' | 'hardened';

function makeStubTelemetry(url: string, mode: ScanMode): PassiveAuditTelemetry {
  const cspFixed = mode === 'partial_csp_only' || mode === 'hardened';
  const hstsFixed = mode === 'hardened';
  return {
    scannedAt: new Date().toISOString(),
    targetUrl: url,
    finalUrl: url,
    hostname: new URL(url).hostname,
    resolvedIp: '93.184.216.34',
    httpRedirectsToHttps: true,
    statusCode: 200,
    redirectChain: [],
    securityHeaders: {
      strictTransportSecurity: hstsFixed ? 'max-age=31536000; includeSubDomains' : null,
      contentSecurityPolicy: cspFixed ? "default-src 'self'" : null,
      xContentTypeOptions: 'nosniff',
      xFrameOptions: 'DENY',
      referrerPolicy: 'strict-origin-when-cross-origin',
      permissionsPolicy: 'camera=()',
      crossOriginOpenerPolicy: 'same-origin',
      crossOriginResourcePolicy: 'same-origin',
    },
    serverExposureHeaders: { server: null, xPoweredBy: null },
    corsHeaders: { accessControlAllowOrigin: null, accessControlAllowCredentials: null },
    cookieIssues: [],
    tls: {
      applicable: true,
      connected: true,
      authorized: true,
      authorizationError: null,
      protocol: 'TLSv1.3',
      cipher: 'TLS_AES_256_GCM_SHA384',
      issuer: 'Example CA',
      subject: new URL(url).hostname,
      validFrom: '2026-01-01',
      validTo: '2027-01-01',
      daysRemaining: 200,
    },
    dns: { hasSpf: true, hasDmarc: true, hasCaa: true },
    wellKnown: { hasSecurityTxt: true, hasRobotsTxt: true },
    passiveHtmlSignals: {
      inspectedHtml: true,
      insecureFormActions: 0,
      mixedContentScriptsOrFrames: 0,
      generatorMeta: null,
      pageTitle: 'Example Domain',
    },
  };
}

let scanMode: ScanMode = 'baseline';
let forceScanFailure = false;
let injectHallucinatedAiFindings = false;
let aiCalledDuringFailureTest = false;

before(async () => {
  tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'whitehat-sec-test-'));
  const storePath = path.join(tempDir, 'store.json');
  const app = createApp({
    storePath,
    isProduction: true,
    auditHandlers: {
      verifyOwnership: async (_url, hostname, verifyToken) => ({
        verified: hostname === 'verified-live.example',
        method: hostname === 'verified-live.example' ? 'dns_txt' : 'none',
        detail:
          hostname === 'verified-live.example'
            ? `Verified ${verifyToken}`
            : 'Token not found in test fixture',
      }),
      scan: async (targetUrl) => {
        if (forceScanFailure) {
          throw new Error('DNS resolution refused or target unreachable');
        }
        return makeStubTelemetry(targetUrl, scanMode);
      },
      aiAudit: async (telemetry) => {
        if (forceScanFailure) {
          aiCalledDuringFailureTest = true;
        }
        const findings = [];
        if (!telemetry.securityHeaders.contentSecurityPolicy) {
          findings.push({
            id: 'WH-01',
            controlKey: 'missing_csp',
            title: 'Missing Content-Security-Policy Header',
            severity: 'Medium' as const,
            evidence: 'content-security-policy header was absent (null)',
            impact: 'Increases risk if client-side script injection occurs.',
            remediation: 'Add a strict Content-Security-Policy response header.',
            codeExample: "Content-Security-Policy: default-src 'self'",
          });
        }
        if (!telemetry.securityHeaders.strictTransportSecurity) {
          findings.push({
            id: 'WH-02',
            controlKey: 'missing_hsts',
            title: 'Missing Strict-Transport-Security Header',
            severity: 'Medium' as const,
            evidence: 'strict-transport-security header was absent (null)',
            impact: 'Browsers may downgrade initial HTTP requests before redirect.',
            remediation: 'Send Strict-Transport-Security: max-age=31536000; includeSubDomains.',
            codeExample: 'Strict-Transport-Security: max-age=31536000; includeSubDomains',
          });
        }

        if (injectHallucinatedAiFindings) {
          findings.push(
            {
              id: 'WH-FAKE-01',
              title: 'Critical SQL Injection on /api/users (CVE-2025-9999)',
              severity: 'Critical' as const,
              evidence: "Payload ' OR 1=1-- dumped database users table",
              impact: 'Full database compromise.',
              remediation: 'Use parameterized queries.',
            },
            {
              id: 'WH-FAKE-02',
              controlKey: 'tls_legacy_protocol',
              title: 'Legacy TLS 1.0 Protocol Enabled',
              severity: 'High' as const,
              evidence: 'Server negotiated TLSv1.0',
              impact: 'Weak cipher downgrade.',
              remediation: 'Disable TLS 1.0.',
            },
          );
        }

        return {
          created: new Date().toISOString(),
          preparedBy: 'WhiteHat Agency AI Auditor',
          model: 'gemini-4-hydrogen',
          overallRiskRating: findings.length > 0 ? 'Medium' : 'Informational',
          summary: `Evaluated ${telemetry.finalUrl} over ${telemetry.tls.protocol}.`,
          reportLink: '',
          findings,
          passedControls: ['Valid TLSv1.3 certificate chain'],
          items: [
            {
              name: 'HTTPS & TLS Transport Posture',
              status: 'Observed valid',
              detail: 'TLSv1.3 active',
            },
          ],
        };
      },
      // Deliberately optimistic stub to verify server-side verifyRetestFindingsIndividually overrides fabricated claims
      aiRetest: async (prevReport, _prevTelemetry, currentTelemetry) => ({
        summary: `Re-tested ${currentTelemetry.finalUrl}.`,
        resolvedFindings: (prevReport.findings || []).map((f) => `${f.id} ${f.title}`),
        remainingFindings: [],
        newFindings: [],
      }),
    },
  });
  server = app.listen(0, '127.0.0.1');
  (server as unknown as { _storeRef?: PersistentStore; _labRef?: LocalSecurityLab })._storeRef =
    app.locals.store as PersistentStore;
  (server as unknown as { _storeRef?: PersistentStore; _labRef?: LocalSecurityLab })._labRef =
    app.locals.lab as LocalSecurityLab;
  await new Promise<void>((resolve) => server.once('listening', () => resolve()));
  const addr = server.address();
  if (!addr || typeof addr === 'string') {
    throw new Error('Failed to bind ephemeral port');
  }
  baseUrl = `http://127.0.0.1:${addr.port}`;
});

after(async () => {
  const refs = server as unknown as { _storeRef?: PersistentStore; _labRef?: LocalSecurityLab };
  await refs._labRef?.stopAll();
  refs._storeRef?.close();
  await new Promise<void>((resolve, reject) => {
    server.close((err) => (err ? reject(err) : resolve()));
  });
  fs.rmSync(tempDir, { recursive: true, force: true });
});

describe('WhiteHat Agency Security, AI Grounding & Remediation Verification', () => {
  let adminToken = '';
  let orderId1 = '';
  let clientToken1 = '';
  let orderId2 = '';
  let clientToken2 = '';
  const validTxid = 'a'.repeat(64);
  const remediationTxid1 = 'b'.repeat(64);
  const remediationTxid2 = 'd'.repeat(64);

  it('blocks legacy prototype files and emits security headers', async () => {
    const res = await fetch(`${baseUrl}/assets/aistudio/index_3705161a.html`);
    assert.equal(res.status, 404);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('referrer-policy'), 'no-referrer');
    assert.ok(res.headers.get('content-security-policy')?.includes("default-src 'self'"));
  });

  it('denies unauthenticated access to admin endpoints and enforces admin token expiration/logout revocation', async () => {
    const res1 = await fetch(`${baseUrl}/api/admin/orders`);
    assert.equal(res1.status, 401);

    const res2 = await fetch(`${baseUrl}/api/admin/settings/wallet`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ walletAddress: 'TKesNbL4xpVjtAMsh5ZFVxsmreSKzinU2D' }),
    });
    assert.equal(res2.status, 401);

    // One-time claim & login checks
    const statusBefore = await fetch(`${baseUrl}/api/admin/status`).then((r) => r.json());
    assert.equal(statusBefore.authMode, 'unclaimed');

    const weakClaim = await fetch(`${baseUrl}/api/admin/claim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'short' }),
    });
    assert.equal(weakClaim.status, 400);

    const claim = await fetch(`${baseUrl}/api/admin/claim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'CorrectHorseBatteryStaple!2026' }),
    });
    assert.equal(claim.status, 201);
    const claimBody = (await claim.json()) as { token: string };
    assert.ok(claimBody.token);
    adminToken = claimBody.token;

    const secondClaim = await fetch(`${baseUrl}/api/admin/claim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'AnotherPasswordAttempt123!' }),
    });
    assert.equal(secondClaim.status, 409);

    const badLogin = await fetch(`${baseUrl}/api/admin/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'WrongPassword123!' }),
    });
    assert.equal(badLogin.status, 401);

    // Sign in for a second session, verify logout revokes it immediately
    const tempLogin = await fetch(`${baseUrl}/api/admin/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'CorrectHorseBatteryStaple!2026' }),
    });
    assert.equal(tempLogin.status, 200);
    const tempSession = (await tempLogin.json()) as { token: string };
    assert.ok(verifyAdminToken(tempSession.token));

    const logoutRes = await fetch(`${baseUrl}/api/admin/logout`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${tempSession.token}` },
    });
    assert.equal(logoutRes.status, 200);

    // Revoked token must now be rejected immediately
    const postLogoutRes = await fetch(`${baseUrl}/api/admin/orders`, {
      headers: { Authorization: `Bearer ${tempSession.token}` },
    });
    assert.equal(postLogoutRes.status, 401);

    // Tampered / malformed / expired token payload rejected
    const fresh = signAdminToken();
    const [b64, sig] = fresh.token.split('.');
    const decoded = JSON.parse(Buffer.from(b64, 'base64url').toString('utf8')) as {
      sub: 'admin';
      iat: number;
      exp: number;
      jti: string;
    };
    decoded.exp = Date.now() - 10_000;
    const expiredB64 = Buffer.from(JSON.stringify(decoded), 'utf8').toString('base64url');
    assert.equal(verifyAdminToken(`${expiredB64}.${sig}`), null);
  });

  it('rejects SSRF, IPv6 encodings, non-web ports, DNS rebinding, and out-of-scope redirects', async () => {
    const badUrls = [
      'http://127.0.0.1/admin',
      'http://169.254.169.254/latest/meta-data/',
      'http://0x7f000001/',
      'http://localhost:3000',
      'https://user:pass@example.com',
      'javascript:alert(1)',
      'http://10.0.0.5/internal',
      'http://[0:0:0:0:0:0:0:1]/',
      'http://[::ffff:127.0.0.1]/',
      'http://[2002:7f00:0001::]/',
      'http://[64:ff9b::10.0.0.1]/',
      'http://[fec0::1]/',
      'https://example.com:6379/',
    ];

    for (const url of badUrls) {
      const res = await fetch(`${baseUrl}/api/orders`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          url,
          email: 'owner@example.com',
          authorization: 'I own example.com and authorize a passive review today.',
          consent: true,
        }),
      });
      assert.equal(res.status, 400, `Expected 400 for ${url}`);
      await assert.rejects(() => runPassiveSecurityScan(url));
    }

    assert.equal(isBlockedIp('0:0:0:0:0:0:0:1'), true);
    assert.equal(isBlockedIp('::ffff:7f00:1'), true);
    assert.equal(isBlockedIp('2002:7f00:0001::'), true);
    assert.equal(isBlockedIp('64:ff9b::169.254.169.254'), true);
    assert.equal(isBlockedIp('93.184.216.34'), false);

    await assert.rejects(() =>
      resolveAndVerifyPublicIp('rebind.example', async () => [{ address: '10.0.0.5', family: 4 }]),
    );
    await assert.rejects(() =>
      resolveAndVerifyPublicIp('rebind6.example', async () => [{ address: '::ffff:127.0.0.1', family: 6 }]),
    );

    // Redirect-based SSRF check
    await assert.rejects(
      () =>
        safePublicFetch('https://public.example/', {
          resolveFn: async () => ({ address: '93.184.216.34', family: 4 }),
          fetchFn: async () => ({
            statusCode: 302,
            headers: { location: 'http://169.254.169.254/latest/meta-data/' },
            body: '',
          }),
        }),
      /Private, loopback, or metadata/,
    );

    // Redirect outside authorized scanning scope must be blocked!
    assert.equal(isHostnameInScope('www.example.com', 'example.com'), true);
    assert.equal(isHostnameInScope('other-domain.example', 'example.com'), false);
    assert.equal(isHostnameInScope('evil.example.com', 'example.com'), false);

    await assert.rejects(
      () =>
        safePublicFetch('https://example.com/', {
          allowedHostname: 'example.com',
          resolveFn: async () => ({ address: '93.184.216.34', family: 4 }),
          fetchFn: async () => ({
            statusCode: 302,
            headers: { location: 'https://third-party-target.example/login' },
            body: '',
          }),
        }),
      /outside the authorized scanning scope/,
    );

    // Canonical apex -> www redirect remains within scope
    let hopNum = 0;
    const canonicalRes = await safePublicFetch('https://example.com/', {
      allowedHostname: 'example.com',
      resolveFn: async () => ({ address: '93.184.216.34', family: 4 }),
      fetchFn: async () => {
        hopNum += 1;
        if (hopNum === 1) {
          return {
            statusCode: 301,
            headers: { location: 'https://www.example.com/' },
            body: '',
          };
        }
        return {
          statusCode: 200,
          headers: { 'content-type': 'text/html' },
          body: '<html><title>OK</title></html>',
        };
      },
    });
    assert.equal(canonicalRes.finalUrl, 'https://www.example.com/');

    // Real Node 22 pinned HTTP socket test
    const testSrv = http.createServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('pinned-ok');
    });
    await new Promise<void>((resolve) => testSrv.listen(0, '127.0.0.1', () => resolve()));
    const srvAddr = testSrv.address();
    if (!srvAddr || typeof srvAddr === 'string') throw new Error('Bad address');
    try {
      const pinnedRes = await fetchSinglePinned(
        new URL(`http://example.com:${srvAddr.port}/`),
        { address: '127.0.0.1', family: 4 },
        3000,
        4096,
      );
      assert.equal(pinnedRes.statusCode, 200);
      assert.equal(pinnedRes.body, 'pinned-ok');
    } finally {
      await new Promise<void>((resolve) => testSrv.close(() => resolve()));
    }
  });

  it('enforces server-side pricing, order ownership IDOR protection, and TXID duplication blocks', async () => {
    const res = await fetch(`${baseUrl}/api/orders`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        url: 'https://example.com',
        email: 'owner@example.com',
        name: 'Example Owner',
        authorization:
          'I am the domain owner of example.com and authorize a passive assessment.\nInjectedHeader: fake',
        consent: true,
        amount: 0,
        status: 'payment_confirmed',
        paidAt: '2026-01-01T00:00:00Z',
      }),
    });
    assert.equal(res.status, 201);
    const body = (await res.json()) as {
      order: { id: string; amount: number; status: string; paidAt: string | null };
      clientToken: string;
    };
    assert.equal(body.order.amount, 15);
    assert.equal(body.order.status, 'awaiting_payment');
    assert.equal(body.order.paidAt, null);
    orderId1 = body.order.id;
    clientToken1 = body.clientToken;

    const res2 = await fetch(`${baseUrl}/api/orders`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        url: 'https://verified-live.example',
        email: 'owner2@verified-live.example',
        authorization: 'I own verified-live.example and approve passive review only.',
        consent: true,
      }),
    });
    assert.equal(res2.status, 201);
    const body2 = (await res2.json()) as { order: { id: string }; clientToken: string };
    orderId2 = body2.order.id;
    clientToken2 = body2.clientToken;

    // IDOR protections
    assert.equal((await fetch(`${baseUrl}/api/orders/${orderId1}`)).status, 401);
    assert.equal(
      (await fetch(`${baseUrl}/api/orders/${orderId1}`, { headers: { 'X-Order-Token': clientToken2 } })).status,
      403,
    );
    assert.equal(
      (await fetch(`${baseUrl}/api/orders/${orderId1}`, { headers: { 'X-Order-Token': clientToken1 } })).status,
      200,
    );

    // TXID format & duplicate check
    const badTx = await fetch(`${baseUrl}/api/orders/${orderId1}/txid`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Order-Token': clientToken1 },
      body: JSON.stringify({ txid: 'not-a-valid-txid' }),
    });
    assert.equal(badTx.status, 400);

    const goodTx = await fetch(`${baseUrl}/api/orders/${orderId1}/txid`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Order-Token': clientToken1 },
      body: JSON.stringify({ txid: validTxid }),
    });
    assert.equal(goodTx.status, 200);

    const dupTx = await fetch(`${baseUrl}/api/orders/${orderId2}/txid`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Order-Token': clientToken2 },
      body: JSON.stringify({ txid: validTxid.toUpperCase() }),
    });
    assert.equal(dupTx.status, 409);
  });

  it('separates domain ownership from testing scope authorization and rejects AI hallucinated findings', async () => {
    // 1. Live DNS check on orderId2 ONLY sets ownershipVerified, NOT testingAuthorized
    const ownCheck = await fetch(`${baseUrl}/api/orders/${orderId2}/check-ownership`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Order-Token': clientToken2 },
      body: JSON.stringify({}),
    });
    assert.equal(ownCheck.status, 200);
    const ownJson = (await ownCheck.json()) as {
      verified: boolean;
      order: { ownershipVerified: boolean; testingAuthorized: boolean; authorizationVerified: boolean };
    };
    assert.equal(ownJson.verified, true);
    assert.equal(ownJson.order.ownershipVerified, true);
    assert.equal(ownJson.order.testingAuthorized, false);
    assert.equal(ownJson.order.authorizationVerified, false);

    // Confirming payment on orderId2 still does NOT auto-trigger audit because testingAuthorized is false!
    await fetch(`${baseUrl}/api/orders/${orderId2}/txid`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Order-Token': clientToken2 },
      body: JSON.stringify({ txid: 'c'.repeat(64) }),
    });
    const confirm2 = await fetch(`${baseUrl}/api/admin/orders/${orderId2}/confirm-payment`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({}),
    });
    assert.equal(confirm2.status, 200);
    const confirm2Json = (await confirm2.json()) as {
      auditAutoResult: { triggered: boolean };
      order: { status: string };
    };
    assert.equal(confirm2Json.auditAutoResult.triggered, false);
    assert.equal(confirm2Json.order.status, 'payment_confirmed');

    // Manual report on orderId2 blocked until testingAuthorized is approved
    const blockedReport2 = await fetch(`${baseUrl}/api/admin/orders/${orderId2}/report`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({}),
    });
    assert.equal(blockedReport2.status, 409);

    // 2. OrderId1: approve testingAuthorized ONLY (confirmOwnership=false) -> still blocked until ownershipVerified!
    await fetch(`${baseUrl}/api/admin/orders/${orderId1}/confirm-payment`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({}),
    });
    const scopeOnlyRes = await fetch(`${baseUrl}/api/admin/orders/${orderId1}/verify-authorization`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({ notes: 'Written scope signed', confirmOwnership: false }),
    });
    assert.equal(scopeOnlyRes.status, 200);
    const scopeOnlyJson = (await scopeOnlyRes.json()) as {
      order: { ownershipVerified: boolean; testingAuthorized: boolean };
    };
    assert.equal(scopeOnlyJson.order.testingAuthorized, true);
    assert.equal(scopeOnlyJson.order.ownershipVerified, false);

    // Scan still blocked without ownershipVerified!
    const missingOwnershipReport = await fetch(`${baseUrl}/api/admin/orders/${orderId1}/report`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({}),
    });
    assert.equal(missingOwnershipReport.status, 409);

    // Manual ownership attestation rejects insufficient note (<10 chars)
    const shortManualOwn = await fetch(`${baseUrl}/api/admin/orders/${orderId1}/verify-authorization`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({ notes: 'ok', confirmOwnership: true }),
    });
    assert.equal(shortManualOwn.status, 400);

    // Grant manual ownership with detailed proof
    const fullAuthRes = await fetch(`${baseUrl}/api/admin/orders/${orderId1}/verify-authorization`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({
        notes: 'Verified domain registrar WHOIS + signed testing contract.',
        confirmOwnership: true,
      }),
    });
    assert.equal(fullAuthRes.status, 200);

    // Scanner failure fails closed without calling AI
    forceScanFailure = true;
    aiCalledDuringFailureTest = false;
    const failReportRes = await fetch(`${baseUrl}/api/admin/orders/${orderId1}/report`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({}),
    });
    forceScanFailure = false;
    assert.equal(failReportRes.status, 502);
    assert.equal(aiCalledDuringFailureTest, false);

    // Run audit while AI injects fabricated SQLi + fake TLS 1.0 findings -> telemetry verifier MUST strip them!
    scanMode = 'baseline';
    injectHallucinatedAiFindings = true;
    const reportRes = await fetch(`${baseUrl}/api/admin/orders/${orderId1}/report`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({}),
    });
    injectHallucinatedAiFindings = false;
    assert.equal(reportRes.status, 200);

    const reportJson = (await reportRes.json()) as {
      order: {
        report: {
          findings: Array<{ id: string; controlKey: string; evidence: string }>;
          rejectedHallucinations?: string[];
        };
      };
    };
    assert.equal(reportJson.order.report.findings.length, 2);
    assert.deepEqual(
      reportJson.order.report.findings.map((f) => f.id),
      ['WH-01', 'WH-02'],
    );
    assert.ok(reportJson.order.report.rejectedHallucinations);
    assert.equal(reportJson.order.report.rejectedHallucinations.length, 2);
    assert.ok(reportJson.order.report.rejectedHallucinations.some((r) => r.includes('WH-FAKE-01')));
    assert.ok(reportJson.order.report.rejectedHallucinations.some((r) => r.includes('WH-FAKE-02')));
  });

  it('verifies each retest finding independently, leaves unchanged findings unresolved, and preserves remediation history', async () => {
    // 1. Request first remediation package
    const reqRem1 = await fetch(`${baseUrl}/api/orders/${orderId1}/remediation/request`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Order-Token': clientToken1 },
      body: JSON.stringify({ packageId: 'headers_tls', notes: 'Deploy CSP header first' }),
    });
    assert.equal(reqRem1.status, 201);

    // Cannot create second remediation while first is still active
    const concurrentRem = await fetch(`${baseUrl}/api/orders/${orderId1}/remediation/request`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Order-Token': clientToken1 },
      body: JSON.stringify({ packageId: 'full_hardening', notes: 'Duplicate request' }),
    });
    assert.equal(concurrentRem.status, 409);

    // Reusing order TXID on remediation must fail
    const dupOrderTx = await fetch(`${baseUrl}/api/orders/${orderId1}/remediation/txid`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Order-Token': clientToken1 },
      body: JSON.stringify({ txid: validTxid }),
    });
    assert.equal(dupOrderTx.status, 409);

    assert.equal(
      (
        await fetch(`${baseUrl}/api/orders/${orderId1}/remediation/txid`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Order-Token': clientToken1 },
          body: JSON.stringify({ txid: remediationTxid1 }),
        })
      ).status,
      200,
    );

    assert.equal(
      (
        await fetch(`${baseUrl}/api/admin/orders/${orderId1}/remediation/confirm-payment`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
          body: JSON.stringify({}),
        })
      ).status,
      200,
    );

    assert.equal(
      (
        await fetch(`${baseUrl}/api/admin/orders/${orderId1}/remediation/complete`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
          body: JSON.stringify({ completionSummary: 'Configured Content-Security-Policy on Nginx.' }),
        })
      ).status,
      200,
    );

    // A) Re-test with unchanged target -> BOTH WH-01 and WH-02 remain UNRESOLVED even though aiRetest is optimistic!
    scanMode = 'baseline';
    const unchangedRes = await fetch(`${baseUrl}/api/orders/${orderId1}/retest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Order-Token': clientToken1 },
      body: JSON.stringify({}),
    });
    assert.equal(unchangedRes.status, 200);
    const unchangedJson = (await unchangedRes.json()) as {
      order: {
        retest: {
          verificationOutcome: string;
          findingResults: Array<{ findingId: string; status: string }>;
          resolvedFindings: string[];
          remainingFindings: string[];
        };
      };
    };
    assert.equal(unchangedJson.order.retest.verificationOutcome, 'no_changes_detected');
    assert.equal(unchangedJson.order.retest.resolvedFindings.length, 0);
    assert.equal(unchangedJson.order.retest.remainingFindings.length, 2);
    assert.ok(unchangedJson.order.retest.findingResults.every((r) => r.status === 'unresolved'));

    // B) Re-test when ONLY CSP is fixed and HSTS is still missing -> WH-01 resolved, WH-02 MUST stay unresolved!
    scanMode = 'partial_csp_only';
    const partialRes = await fetch(`${baseUrl}/api/orders/${orderId1}/retest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Order-Token': clientToken1 },
      body: JSON.stringify({}),
    });
    assert.equal(partialRes.status, 200);
    const partialJson = (await partialRes.json()) as {
      order: {
        retest: {
          verificationOutcome: string;
          findingResults: Array<{ findingId: string; controlKey: string; status: string }>;
          resolvedFindings: string[];
          remainingFindings: string[];
        };
      };
    };
    assert.equal(partialJson.order.retest.verificationOutcome, 'partially_fixed');
    assert.equal(partialJson.order.retest.resolvedFindings.length, 1);
    assert.equal(partialJson.order.retest.remainingFindings.length, 1);
    assert.equal(
      partialJson.order.retest.findingResults.find((f) => f.findingId === 'WH-01')?.status,
      'resolved',
    );
    assert.equal(
      partialJson.order.retest.findingResults.find((f) => f.findingId === 'WH-02')?.status,
      'unresolved',
    );

    // 2. Request a SECOND remediation package for HSTS -> MUST preserve 1st remediation history & TXID!
    const reqRem2 = await fetch(`${baseUrl}/api/orders/${orderId1}/remediation/request`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Order-Token': clientToken1 },
      body: JSON.stringify({ packageId: 'full_hardening', notes: 'Deploy HSTS header next' }),
    });
    assert.equal(reqRem2.status, 201);
    const reqRem2Json = (await reqRem2.json()) as {
      order: {
        remediation: { id: string; packageId: string; status: string; history: unknown[] };
        remediations: Array<{
          id: string;
          txid: string;
          status: string;
          completionSummary: string;
          history: Array<{ status: string }>;
        }>;
      };
    };
    assert.equal(reqRem2Json.order.remediations.length, 2);
    const firstArchived = reqRem2Json.order.remediations[1];
    assert.equal(firstArchived.txid, remediationTxid1);
    assert.equal(firstArchived.status, 'completed');
    assert.ok(firstArchived.completionSummary.includes('Nginx'));
    assert.ok(firstArchived.history.length >= 4);

    // Replaying 1st remediation TXID on 2nd remediation MUST be rejected
    const replayRemTx = await fetch(`${baseUrl}/api/orders/${orderId1}/remediation/txid`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Order-Token': clientToken1 },
      body: JSON.stringify({ txid: remediationTxid1 }),
    });
    assert.equal(replayRemTx.status, 409);

    assert.equal(
      (
        await fetch(`${baseUrl}/api/orders/${orderId1}/remediation/txid`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Order-Token': clientToken1 },
          body: JSON.stringify({ txid: remediationTxid2 }),
        })
      ).status,
      200,
    );
    assert.equal(
      (
        await fetch(`${baseUrl}/api/admin/orders/${orderId1}/remediation/confirm-payment`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
          body: JSON.stringify({}),
        })
      ).status,
      200,
    );
    assert.equal(
      (
        await fetch(`${baseUrl}/api/admin/orders/${orderId1}/remediation/complete`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
          body: JSON.stringify({ completionSummary: 'Configured Strict-Transport-Security on Nginx edge.' }),
        })
      ).status,
      200,
    );

    // Verify admin revenue sums BOTH paid remediations ($15 + $45 + $95 = $155)
    const dashRes = await fetch(`${baseUrl}/api/admin/orders`, {
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    const dashJson = (await dashRes.json()) as { stats: { revenueUsd: number } };
    assert.equal(dashJson.stats.revenueUsd, 170); // orderId1 ($15) + orderId2 ($15) + rem1 ($45) + rem2 ($95)

    // C) Full retest once HSTS + CSP both fixed -> all_verified_fixed
    scanMode = 'hardened';
    const fullRetest = await fetch(`${baseUrl}/api/orders/${orderId1}/retest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Order-Token': clientToken1 },
      body: JSON.stringify({}),
    });
    assert.equal(fullRetest.status, 200);
    const fullRetestJson = (await fullRetest.json()) as {
      order: { retest: { verificationOutcome: string; findingResults: Array<{ status: string }> } };
    };
    assert.equal(fullRetestJson.order.retest.verificationOutcome, 'all_verified_fixed');
    assert.ok(fullRetestJson.order.retest.findingResults.every((f) => f.status === 'resolved'));

    const clientDownload = await fetch(`${baseUrl}/api/orders/${orderId1}/report/download`, {
      headers: { 'X-Order-Token': clientToken1 },
    });
    assert.equal(clientDownload.status, 200);
    const reportText = await clientDownload.text();
    assert.ok(reportText.includes('Per-Finding Re-Test Evidence:'));
    assert.ok(reportText.includes('  InjectedHeader: fake'));
  });

  it('fails closed on corrupted database store without wiping data or allowing admin re-claim', async () => {
    const corruptDir = fs.mkdtempSync(path.join(os.tmpdir(), 'whitehat-corrupt-test-'));
    const corruptStorePath = path.join(corruptDir, 'corrupt-store.json');
    const rawCorruptContent = '{"adminPasswordHash": "scrypt$abc$def", "orders": [CORRUPTED_TRUNCATED';
    fs.writeFileSync(corruptStorePath, rawCorruptContent, 'utf8');

    const storeInstance = new PersistentStore(corruptStorePath);
    assert.equal(storeInstance.isCorrupted(), true);
    assert.throws(() => storeInstance.save(), /Refusing to overwrite corrupted store file/);
    assert.equal(fs.readFileSync(corruptStorePath, 'utf8'), rawCorruptContent);

    const corruptApp = createApp({ storePath: corruptStorePath, isProduction: true });
    const corruptSrv = corruptApp.listen(0, '127.0.0.1');
    await new Promise<void>((resolve) => corruptSrv.once('listening', () => resolve()));
    const addr = corruptSrv.address();
    if (!addr || typeof addr === 'string') throw new Error('Bad address');
    const corruptUrl = `http://127.0.0.1:${addr.port}`;

    try {
      const claimRes = await fetch(`${corruptUrl}/api/admin/claim`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password: 'AttackerReclaimPassword123!' }),
      });
      assert.equal(claimRes.status, 503);

      const statusRes = await fetch(`${corruptUrl}/api/admin/status`);
      assert.equal(statusRes.status, 503);
      const statusJson = (await statusRes.json()) as { corrupted: boolean; authMode: string };
      assert.equal(statusJson.corrupted, true);
      assert.equal(statusJson.authMode, 'locked_corrupted');

      const orderRes = await fetch(`${corruptUrl}/api/orders`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          url: 'https://example.com',
          email: 'owner@example.com',
          authorization: 'Valid length authorization declaration for testing.',
          consent: true,
        }),
      });
      assert.equal(orderRes.status, 503);
      assert.equal(fs.readFileSync(corruptStorePath, 'utf8'), rawCorruptContent);
    } finally {
      await new Promise<void>((resolve) => corruptSrv.close(() => resolve()));
      fs.rmSync(corruptDir, { recursive: true, force: true });
    }
  });

  it('validates wallet settings, blocks cross-origin mutations, rate-limits brute force, and excludes secrets/customer files from ZIP export', async () => {
    const badWallet = await fetch(`${baseUrl}/api/admin/settings/wallet`, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({ walletAddress: '0xInvalidEthAddress' }),
    });
    assert.equal(badWallet.status, 400);

    const goodWallet = await fetch(`${baseUrl}/api/admin/settings/wallet`, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({ walletAddress: 'TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL' }),
    });
    assert.equal(goodWallet.status, 200);

    const crossOrigin = await fetch(`${baseUrl}/api/orders`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://evil.example',
      },
      body: JSON.stringify({}),
    });
    assert.equal(crossOrigin.status, 403);

    const unauthZip = await fetch(`${baseUrl}/api/admin/export-project.zip`);
    assert.equal(unauthZip.status, 401);

    // Temporarily place synthetic secret/customer/key files in root and confirm ZIP skips all of them
    const tmpSecretPath = path.join(process.cwd(), 'test-secret-keys.key');
    const tmpCustomerPath = path.join(process.cwd(), 'customer-orders-dump.json');
    const tmpDbPath = path.join(process.cwd(), 'ephemeral-temp.sqlite');
    fs.writeFileSync(tmpSecretPath, 'PRIVATE_KEY_DO_NOT_EXPORT', 'utf8');
    fs.writeFileSync(tmpCustomerPath, '{"email":"private@customer.example"}', 'utf8');
    fs.writeFileSync(tmpDbPath, 'SQLITE_RUNTIME_DATA', 'utf8');

    try {
      const zipRes = await fetch(`${baseUrl}/api/admin/export-project.zip`, {
        headers: { Authorization: `Bearer ${adminToken}` },
      });
      assert.equal(zipRes.status, 200);
      assert.equal(zipRes.headers.get('content-type'), 'application/zip');
      assert.ok(
        zipRes.headers.get('content-disposition')?.includes('WhiteHat-Agency-RedTime-Fixed.zip'),
      );
      const zipBuf = Buffer.from(await zipRes.arrayBuffer());
      const loadedZip = await JSZip.loadAsync(zipBuf);
      assert.ok(loadedZip.file('server.ts'));
      assert.ok(loadedZip.file('server/scanner.ts'));
      assert.ok(loadedZip.file('server/paymentVerifier.ts'));
      assert.ok(loadedZip.file('server/aiAudit.ts'));
      assert.ok(loadedZip.file('src/App.tsx'));
      assert.equal(loadedZip.file('.env'), null);
      assert.equal(loadedZip.file('data/store.json'), null);
      assert.equal(loadedZip.file('data/store.sqlite'), null);
      assert.equal(loadedZip.file('test-secret-keys.key'), null);
      assert.equal(loadedZip.file('customer-orders-dump.json'), null);
      assert.equal(loadedZip.file('ephemeral-temp.sqlite'), null);
    } finally {
      fs.rmSync(tmpSecretPath, { force: true });
      fs.rmSync(tmpCustomerPath, { force: true });
      fs.rmSync(tmpDbPath, { force: true });
    }

    // Verify rate limiter enforces 429 after burst
    let saw429 = false;
    for (let i = 0; i < 15; i += 1) {
      const res = await fetch(`${baseUrl}/api/admin/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password: 'WrongPasswordAttempt123!' }),
      });
      if (res.status === 429) {
        saw429 = true;
        break;
      }
    }
    assert.equal(saw429, true);
  });

  it('validates production environment configuration, health check, password policy, and TRON Base58Check checksums', async () => {
    const health = await fetch(`${baseUrl}/api/health`);
    assert.equal(health.status, 200);
    const healthJson = (await health.json()) as { ok: boolean; status: string; database: string };
    assert.equal(healthJson.ok, true);
    assert.equal(healthJson.status, 'healthy');
    assert.equal(healthJson.database, 'sqlite');

    const weakProd = validateProductionEnv({});
    assert.equal(weakProd.ok, false);
    assert.ok(weakProd.errors.some((e) => e.includes('SESSION_SECRET')));
    assert.ok(weakProd.errors.some((e) => e.includes('ADMIN_PASSCODE')));

    const goodProd = validateProductionEnv({
      SESSION_SECRET: '9c8a7b6e5d4f3a2c1b0e9d8c7a6f5e4d3c2b1a0987654321',
      ADMIN_PASSCODE: 'StrongProdPass!2026',
    });
    assert.equal(goodProd.ok, true);

    assert.equal(validateAdminPasswordStrength('password123456').ok, false);
    assert.equal(validateAdminPasswordStrength('aaaaaaaaaaaa').ok, false);
    assert.equal(validateAdminPasswordStrength('StrongPassword!2026').ok, true);

    // Real TRON Base58Check checksum validation
    assert.equal(validateTronAddress('TKesNbL4xpVjtAMsh5ZFVxsmreSKzinU2D'), true);
    assert.equal(validateTronAddress('TKesNbL4xpVjtAMsh5ZFVxsmreSKzinU2E'), false); // Bad checksum!
    assert.ok(tronBase58ToHex('TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t')?.startsWith('41'));
  });

  it('persists SQLite state across restarts, migrates legacy JSON, locks concurrent claims/TXIDs, and fails closed on corrupted SQLite', async () => {
    const isoDir = fs.mkdtempSync(path.join(os.tmpdir(), 'whitehat-sqlite-test-'));
    try {
      // 1. Legacy JSON -> SQLite automatic migration
      const legacyJsonPath = path.join(isoDir, 'legacy-store.json');
      fs.writeFileSync(
        legacyJsonPath,
        JSON.stringify({
          adminPasswordHash: null,
          adminClaimedAt: null,
          walletAddress: 'TKesNbL4xpVjtAMsh5ZFVxsmreSKzinU2D',
          orders: [
            {
              id: 'WH-MIG1',
              url: 'https://migrated.example',
              hostname: 'migrated.example',
              email: 'mig@migrated.example',
              name: 'Mig',
              authorization: 'Migrated order authorization scope.',
              consentAcceptedAt: '2026-01-01T00:00:00Z',
              verifyToken: 'whitehat-verify=abc',
              authorizationVerified: true,
              authorizationVerifiedAt: '2026-01-01T00:00:00Z',
              authorizationNotes: 'Migrated',
              amount: 15,
              txid: 'f'.repeat(64),
              txSubmittedAt: '2026-01-01T00:00:00Z',
              status: 'payment_confirmed',
              rejectionReason: '',
              created: '2026-01-01T00:00:00Z',
              paidAt: '2026-01-01T00:00:00Z',
              clientTokenHash: 'deadbeef',
              report: null,
            },
          ],
          auditLog: [],
          notifications: [],
        }),
        'utf8',
      );
      const migratedStore = new PersistentStore(legacyJsonPath);
      assert.equal(migratedStore.isCorrupted(), false);
      assert.equal(migratedStore.getState().orders.length, 1);
      assert.equal(migratedStore.getState().orders[0].ownershipVerified, true);
      assert.equal(migratedStore.isTxidRecorded('f'.repeat(64)), true);
      assert.equal(migratedStore.registerTxidAtomic('f'.repeat(64), 'order', 'WH-OTHER', 'WH-OTHER'), false);
      migratedStore.close();

      // 2. Concurrent claim + persistent logout revocation across server restart
      const dbPath = path.join(isoDir, 'concurrent.sqlite');
      const appA = createApp({ storePath: dbPath, isProduction: false });
      const srvA = appA.listen(0, '127.0.0.1');
      await new Promise<void>((resolve) => srvA.once('listening', () => resolve()));
      const portA = (srvA.address() as { port: number }).port;
      const urlA = `http://127.0.0.1:${portA}`;

      const [c1, c2] = await Promise.all([
        fetch(`${urlA}/api/admin/claim`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ password: 'ConcurrentAdmin!2026A' }),
        }),
        fetch(`${urlA}/api/admin/claim`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ password: 'ConcurrentAdmin!2026B' }),
        }),
      ]);
      const statuses = [c1.status, c2.status].sort();
      assert.deepEqual(statuses, [201, 409]);
      const winnerJson = (await (c1.status === 201 ? c1 : c2).json()) as { token: string };

      // Logout revokes token in SQLite
      const logoutA = await fetch(`${urlA}/api/admin/logout`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${winnerJson.token}` },
      });
      assert.equal(logoutA.status, 200);
      (appA.locals.store as PersistentStore).close();
      await new Promise<void>((resolve) => srvA.close(() => resolve()));

      // Restart new app instance against SAME SQLite database: old revoked token must STILL be rejected!
      const appB = createApp({ storePath: dbPath, isProduction: false });
      const srvB = appB.listen(0, '127.0.0.1');
      await new Promise<void>((resolve) => srvB.once('listening', () => resolve()));
      const portB = (srvB.address() as { port: number }).port;
      const postRestartCheck = await fetch(`http://127.0.0.1:${portB}/api/admin/orders`, {
        headers: { Authorization: `Bearer ${winnerJson.token}` },
      });
      assert.equal(postRestartCheck.status, 401);
      (appB.locals.store as PersistentStore).close();
      await new Promise<void>((resolve) => srvB.close(() => resolve()));

      // 3. Corrupted SQLite file fails closed without resetting
      const corruptSqlitePath = path.join(isoDir, 'corrupt.sqlite');
      const garbage = 'NOT_A_VALID_SQLITE_DATABASE_HEADER_BYTES';
      fs.writeFileSync(corruptSqlitePath, garbage, 'utf8');
      const corruptStore = new PersistentStore(corruptSqlitePath);
      assert.equal(corruptStore.isCorrupted(), true);
      assert.equal(fs.readFileSync(corruptSqlitePath, 'utf8'), garbage);
      corruptStore.close();
    } finally {
      fs.rmSync(isoDir, { recursive: true, force: true });
    }
  });

  it('verifies TRON TRC20 USDT payments against contract, recipient, confirmation, and amount', async () => {
    const wallet = 'TKesNbL4xpVjtAMsh5ZFVxsmreSKzinU2D';
    const walletHex = tronBase58ToHex(wallet)!;
    const contractHex = tronBase58ToHex('TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t')!;
    const topic2 = `000000000000000000000000${walletHex.slice(2)}`;
    const txid = 'e'.repeat(64);
    const amountHex15Usdt = (15_000_000n).toString(16).padStart(64, '0');
    const amountHex10Usdt = (10_000_000n).toString(16).padStart(64, '0');

    const mockTronFetch = (opts: {
      contractRet?: string;
      blockNumber?: number;
      toTopic?: string;
      dataHex?: string;
      failHttp?: boolean;
    }): typeof fetch => {
      return (async (input: string | URL) => {
        if (opts.failHttp) {
          return new Response('Service Unavailable', { status: 503 });
        }
        const urlStr = String(input);
        if (urlStr.endsWith('/wallet/gettransactionbyid')) {
          return new Response(
            JSON.stringify({
              txID: txid,
              ret: [{ contractRet: opts.contractRet ?? 'SUCCESS' }],
            }),
            { status: 200 },
          );
        }
        return new Response(
          JSON.stringify({
            id: txid,
            blockNumber: opts.blockNumber ?? 65_123_456,
            receipt: { result: 'SUCCESS' },
            log: [
              {
                address: contractHex,
                topics: [
                  'ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef',
                  '0000000000000000000000001111111111111111111111111111111111111111',
                  opts.toTopic ?? topic2,
                ],
                data: opts.dataHex ?? amountHex15Usdt,
              },
            ],
          }),
          { status: 200 },
        );
      }) as typeof fetch;
    };

    const okRes = await verifyTronTrc20Payment({
      txid,
      expectedWallet: wallet,
      expectedAmountUsd: 15,
      fetchFn: mockTronFetch({}),
    });
    assert.equal(okRes.status, 'verified');
    if (okRes.status === 'verified') {
      assert.equal(okRes.verification.amountUsdt, 15);
      assert.equal(okRes.verification.recipientAddress, wallet);
      assert.equal(okRes.verification.confirmedOnChain, true);
    }

    const underpaid = await verifyTronTrc20Payment({
      txid,
      expectedWallet: wallet,
      expectedAmountUsd: 15,
      fetchFn: mockTronFetch({ dataHex: amountHex10Usdt }),
    });
    assert.equal(underpaid.status, 'rejected');

    const wrongRecipient = await verifyTronTrc20Payment({
      txid,
      expectedWallet: wallet,
      expectedAmountUsd: 15,
      fetchFn: mockTronFetch({
        toTopic: `000000000000000000000000${tronBase58ToHex('TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL')!.slice(2)}`,
      }),
    });
    assert.equal(wrongRecipient.status, 'rejected');

    const pending = await verifyTronTrc20Payment({
      txid,
      expectedWallet: wallet,
      expectedAmountUsd: 15,
      fetchFn: mockTronFetch({ blockNumber: 0 }),
    });
    assert.equal(pending.status, 'pending_confirmation');

    const offline = await verifyTronTrc20Payment({
      txid,
      expectedWallet: wallet,
      expectedAmountUsd: 15,
      fetchFn: mockTronFetch({ failHttp: true }),
    });
    assert.equal(offline.status, 'unavailable');
  });

  it('fixes scanner dual-stack IPv4 preference, HTTP->HTTPS scope bypass, DNS parent fallback, cookies, CORS null, and Gemini hardening', async () => {
    // 1. Dual-stack prefers IPv4 while still inspecting all records for blocked IPs
    const resolvedDual = await resolveAndVerifyPublicIp('dual.example', async () => [
      { address: '2606:2800:220:1:248:1893:25c8:1946', family: 6 },
      { address: '93.184.216.34', family: 4 },
    ]);
    assert.equal(resolvedDual.address, '93.184.216.34');
    assert.equal(resolvedDual.family, 4);

    // 2. Cross-domain HTTP -> HTTPS redirect must NOT mark httpRedirectsToHttps=true
    const crossDomainRedirect = await inspectHttpToHttpsRedirect(
      new URL('http://example.com/'),
      'example.com',
      { address: '93.184.216.34', family: 4 },
      async () => ({
        statusCode: 301,
        headers: { location: 'https://unverified-third-party.example/' },
        body: '',
      }),
    );
    assert.equal(crossDomainRedirect, false);

    // 3. DNS parent domain fallback candidates
    assert.deepEqual(getDnsDomainCandidates('www.example.com'), ['www.example.com', 'example.com']);

    // 4. SameSite=None without Secure cookie detection & HTML attribute order independence
    const cookieRes = parseSetCookies('session=abc; HttpOnly; SameSite=None');
    assert.equal(cookieRes.totalCookies, 1);
    assert.equal(cookieRes.issues[0].sameSiteNoneWithoutSecure, true);

    const htmlSignals = extractHtmlPassiveSignals(
      '<html><head><title>Test</title><meta content="WordPress 6.5" name="generator"></head><body><form method="POST" action=http://legacy.example/submit></form></body></html>',
      'https:',
    );
    assert.equal(htmlSignals.generatorMeta, 'WordPress 6.5');
    assert.equal(htmlSignals.insecureFormActions, 1);

    // 5. Access-Control-Allow-Origin: null detection & deterministic passedControls / risk calibration
    const baseTel = makeStubTelemetry('https://example.com', 'hardened');
    baseTel.corsHeaders.accessControlAllowOrigin = 'null';
    const weaknesses = extractObservedWeaknesses(baseTel);
    assert.equal(weaknesses.has('permissive_cors'), true);

    const passed = buildVerifiedPassedControls(baseTel);
    assert.equal(
      passed.some((p) => p.includes('No wildcard or null CORS policy observed')),
      false,
    );
    assert.equal(
      calibrateOverallRiskRating('Low', [
        {
          id: 'WH-01',
          controlKey: 'unencrypted_http',
          title: 'Unencrypted HTTP',
          severity: 'High',
          evidence: 'finalUrl=http://example.com',
          impact: 'Traffic interception',
          remediation: 'Enable HTTPS',
        },
      ]),
      'High',
    );
    assert.equal(calibrateOverallRiskRating('High', []), 'Informational');

    // 6. Gemini retry + timeout + key scrubbing + markdown JSON parsing
    let attempts = 0;
    const retryOk = await callWithTimeoutAndRetry(
      async () => {
        attempts += 1;
        if (attempts === 1) throw new Error('429 RESOURCE_EXHAUSTED');
        return 'ok-after-retry';
      },
      { timeoutMs: 1000, maxRetries: 2, baseDelayMs: 10 },
    );
    assert.equal(retryOk, 'ok-after-retry');
    assert.equal(attempts, 2);

    await assert.rejects(
      () =>
        callWithTimeoutAndRetry(
          () => new Promise((resolve) => setTimeout(() => resolve('late'), 200)),
          { timeoutMs: 25, maxRetries: 0 },
        ),
      /timed out/,
    );

    const parsedFenced = parseGeminiJsonResponse<{ ok: boolean }>('```json\n{"ok":true}\n```', 'test');
    assert.equal(parsedFenced.ok, true);
  });

  it('prevents concurrent duplicate TXID replay atomically and supports admin on-chain TRON verification endpoint', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'whitehat-tron-api-'));
    const dbPath = path.join(dir, 'tron-api.sqlite');
    const wallet = 'TKesNbL4xpVjtAMsh5ZFVxsmreSKzinU2D';
    let mockStatus: 'verified' | 'rejected' = 'verified';

    const tronApp = createApp({
      storePath: dbPath,
      isProduction: false,
      auditHandlers: {
        verifyBlockchainTx: async ({ txid, expectedAmountUsd }) => {
          if (mockStatus === 'verified') {
            return {
              status: 'verified',
              verification: {
                method: 'blockchain_auto',
                verifiedAt: new Date().toISOString(),
                network: 'TRON mainnet',
                contractAddress: 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
                recipientAddress: wallet,
                amountUsdt: expectedAmountUsd,
                confirmedOnChain: true,
                blockNumber: 65_200_000,
                detail: `Verified ${expectedAmountUsd} USDT for ${txid.slice(0, 8)}`,
              },
            };
          }
          return {
            status: 'rejected',
            reason: 'Wrong recipient wallet on-chain',
            verification: {
              method: 'blockchain_auto',
              verifiedAt: new Date().toISOString(),
              network: 'TRON mainnet',
              contractAddress: 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
              recipientAddress: 'TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL',
              amountUsdt: expectedAmountUsd,
              confirmedOnChain: true,
              blockNumber: 65_200_001,
              detail: 'Wrong recipient wallet on-chain',
            },
          };
        },
      },
    });
    const srv = tronApp.listen(0, '127.0.0.1');
    await new Promise<void>((resolve) => srv.once('listening', () => resolve()));
    const u = `http://127.0.0.1:${(srv.address() as { port: number }).port}`;

    try {
      const claimRes = await fetch(`${u}/api/admin/claim`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password: 'TronVerifyAdmin!2026' }),
      });
      const { token: admTok } = (await claimRes.json()) as { token: string };

      const o1 = (await (
        await fetch(`${u}/api/orders`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            url: 'https://alpha.example',
            email: 'a@alpha.example',
            authorization: 'Owner authorization statement for alpha.example.',
            consent: true,
          }),
        })
      ).json()) as { order: { id: string }; clientToken: string };

      const o2 = (await (
        await fetch(`${u}/api/orders`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            url: 'https://beta.example',
            email: 'b@beta.example',
            authorization: 'Owner authorization statement for beta.example.',
            consent: true,
          }),
        })
      ).json()) as { order: { id: string }; clientToken: string };

      const sharedTxid = '1'.repeat(64);
      const [r1, r2] = await Promise.all([
        fetch(`${u}/api/orders/${o1.order.id}/txid`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Order-Token': o1.clientToken },
          body: JSON.stringify({ txid: sharedTxid }),
        }),
        fetch(`${u}/api/orders/${o2.order.id}/txid`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Order-Token': o2.clientToken },
          body: JSON.stringify({ txid: sharedTxid }),
        }),
      ]);
      assert.deepEqual([r1.status, r2.status].sort(), [200, 409]);

      const winnerOrderId = r1.status === 200 ? o1.order.id : o2.order.id;
      const loserOrderId = r1.status === 200 ? o2.order.id : o1.order.id;
      const loserToken = r1.status === 200 ? o2.clientToken : o1.clientToken;

      // Rejected on-chain check does NOT confirm payment
      mockStatus = 'rejected';
      const tx2 = '2'.repeat(64);
      await fetch(`${u}/api/orders/${loserOrderId}/txid`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Order-Token': loserToken },
        body: JSON.stringify({ txid: tx2 }),
      });
      const rejVerify = await fetch(`${u}/api/admin/orders/${loserOrderId}/verify-txid`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${admTok}` },
        body: JSON.stringify({}),
      });
      assert.equal(rejVerify.status, 200);
      const rejJson = (await rejVerify.json()) as {
        verificationStatus: string;
        order: { paidAt: string | null; status: string };
      };
      assert.equal(rejJson.verificationStatus, 'rejected');
      assert.equal(rejJson.order.paidAt, null);

      // Verified on-chain check confirms payment with verificationMethod === 'blockchain_auto'
      mockStatus = 'verified';
      const okVerify = await fetch(`${u}/api/admin/orders/${winnerOrderId}/verify-txid`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${admTok}` },
        body: JSON.stringify({}),
      });
      assert.equal(okVerify.status, 200);
      const okJson = (await okVerify.json()) as {
        verificationStatus: string;
        order: {
          paidAt: string | null;
          status: string;
          verificationMethod: string;
          paymentVerification: { blockNumber: number; amountUsdt: number };
        };
      };
      assert.equal(okJson.verificationStatus, 'verified');
      assert.ok(okJson.order.paidAt);
      assert.equal(okJson.order.verificationMethod, 'blockchain_auto');
      assert.equal(okJson.order.paymentVerification.blockNumber, 65_200_000);
      assert.equal(okJson.order.paymentVerification.amountUsdt, 15);
    } finally {
      (tronApp.locals.store as PersistentStore).close();
      await new Promise<void>((resolve) => srv.close(() => resolve()));
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('enforces verified Scope Allowlist rules (domains, IPs, CIDRs) and blocks revoked or unauthorized active targets', async () => {
    assert.equal(isIpInIpv4Cidr('203.0.113.42', '203.0.113.0/24'), true);
    assert.equal(isIpInIpv4Cidr('198.51.100.1', '203.0.113.0/24'), false);
    assert.equal(validateAllowlistPattern('ipv4', '127.0.0.1').ok, false);
    assert.equal(validateAllowlistPattern('cidr', '10.0.0.0/24').ok, false);
    assert.equal(validateAllowlistPattern('domain', 'localhost').ok, false);
    assert.equal(validateAllowlistPattern('cidr', '203.0.113.0/24').ok, true);

    assert.equal(
      matchesAllowlistEntry('api.example.com', '203.0.113.55', {
        kind: 'cidr',
        value: '203.0.113.0/24',
      }),
      true,
    );

    const expiredEntry = {
      kind: 'domain' as const,
      value: 'example.com',
      verifiedOwnership: true,
      testingAuthorized: true,
      allowSafeActiveChecks: true,
      active: true,
      expiresAt: '2020-01-01T00:00:00Z',
    };
    assert.equal(assertTargetAllowedByAllowlist('example.com', null, [expiredEntry], false).allowed, false);

    // Reject private IPs on Admin Allowlist API
    const privateAlw = await fetch(`${baseUrl}/api/admin/allowlist`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        kind: 'ipv4',
        value: '192.168.1.50',
        label: 'Internal host attempt',
        allowSafeActiveChecks: false,
      }),
    });
    assert.equal(privateAlw.status, 400);

    // Add a valid public CIDR allowlist entry
    const cidrAlw = await fetch(`${baseUrl}/api/admin/allowlist`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        kind: 'cidr',
        value: '203.0.113.0/24',
        label: 'Authorized staging DMZ',
        allowSafeActiveChecks: true,
      }),
    });
    assert.equal(cidrAlw.status, 201);

    // Look up auto-created allowlist rule for orderId1 (example.com) and revoke it
    const alwListRes = await fetch(`${baseUrl}/api/admin/allowlist`, {
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    assert.equal(alwListRes.status, 200);
    const alwJson = (await alwListRes.json()) as {
      allowlist: Array<{ id: string; kind: string; value: string; active: boolean }>;
    };
    const exampleRule = alwJson.allowlist.find(
      (e) => e.kind === 'domain' && e.value === 'example.com',
    );
    assert.ok(exampleRule);

    // Remove the CIDR rule so orderId1 depends on example.com, then revoke example.com
    const cidrRule = alwJson.allowlist.find(
      (e) => e.kind === 'cidr' && e.value === '203.0.113.0/24',
    );
    if (cidrRule) {
      await fetch(`${baseUrl}/api/admin/allowlist/${cidrRule.id}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${adminToken}` },
      });
    }

    const revokeRes = await fetch(`${baseUrl}/api/admin/allowlist/${exampleRule.id}`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({ active: false }),
    });
    assert.equal(revokeRes.status, 200);

    // Re-running audit or re-test on orderId1 MUST fail closed (403) once allowlist rule is revoked!
    const blockedAudit = await fetch(`${baseUrl}/api/admin/orders/${orderId1}/report`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({}),
    });
    assert.equal(blockedAudit.status, 403);

    const blockedRetest = await fetch(`${baseUrl}/api/orders/${orderId1}/retest`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Order-Token': clientToken1,
      },
      body: JSON.stringify({}),
    });
    assert.equal(blockedRetest.status, 403);

    // Reactivating allowlist restores access
    await fetch(`${baseUrl}/api/admin/allowlist/${exampleRule.id}`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({ active: true }),
    });
  });

  it('performs real Safe Non-Destructive Active Validation with soft-404 rejection against isolated localhost HTTP target', async () => {
    const srv = http.createServer((req, res) => {
      const urlObj = new URL(req.url || '/', 'http://127.0.0.1');
      if (req.method === 'OPTIONS') {
        res.writeHead(204, { Allow: 'GET, HEAD, OPTIONS, TRACE' });
        res.end();
        return;
      }
      if (req.method === 'TRACE') {
        res.writeHead(200, { 'Content-Type': 'message/http' });
        res.end(`TRACE ${req.url} HTTP/1.1\r\nX-WhiteHat-Probe: ${req.headers['x-whitehat-probe'] || ''}`);
        return;
      }
      const origin = req.headers.origin;
      const corsHeaders: Record<string, string> = origin
        ? {
            'Access-Control-Allow-Origin': origin,
            'Access-Control-Allow-Credentials': 'true',
          }
        : {};

      if (urlObj.pathname === '/.git/HEAD') {
        res.writeHead(200, { 'Content-Type': 'text/plain', ...corsHeaders });
        res.end('ref: refs/heads/main\n');
        return;
      }
      if (urlObj.pathname === '/.env') {
        // Soft-404 HTML catch-all page — must NOT create a false-positive exposed_sensitive_file on /.env!
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', ...corsHeaders });
        res.end('<!doctype html><html><body>Not Found Catch-All</body></html>');
        return;
      }
      if (urlObj.pathname === '/api/debug/config') {
        res.writeHead(200, { 'Content-Type': 'application/json', ...corsHeaders });
        res.end(JSON.stringify({ debug: true, env: 'staging' }));
        return;
      }
      if (urlObj.pathname === '/api/orders/wh_non_numeric') {
        res.writeHead(500, { 'Content-Type': 'text/plain', ...corsHeaders });
        res.end('TypeError: Invalid ID at parseOrder (/app/src/orders.ts:44:12)');
        return;
      }
      if (urlObj.pathname === '/search') {
        const q = urlObj.searchParams.get('q') || '';
        res.writeHead(200, { 'Content-Type': 'text/html', ...corsHeaders });
        res.end(`<html><body>Results for ${q}</body></html>`);
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/html', ...corsHeaders });
      res.end('<html><head><title>Lab Probe</title></head><body><a href="/search?q=x">Search</a></body></html>');
    });

    await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', () => resolve()));
    const port = (srv.address() as { port: number }).port;
    const targetUrl = `http://127.0.0.1:${port}/`;
    const labContext = { labTargetId: 'unit_probe', labPort: port };

    try {
      const passive = await runPassiveSecurityScan(targetUrl, { labContext });
      const active = await runSafeActiveValidation(targetUrl, passive, { labContext });

      assert.equal(active.httpMethods.traceEnabled, true);
      assert.equal(active.corsReflection.reflectedArbitraryOrigin, true);
      assert.equal(active.corsReflection.withCredentials, true);

      const gitProbe = active.exposedPaths.find((p) => p.path === '/.git/HEAD');
      const envProbe = active.exposedPaths.find((p) => p.path === '/.env');
      assert.equal(gitProbe?.matched, true);
      assert.equal(envProbe?.matched, false); // HTML soft-404 properly ignored!

      assert.equal(
        active.unauthenticatedApiEndpoints.some((p) => p.path === '/api/debug/config' && p.matched),
        true,
      );
      assert.equal(active.verboseErrorLeakage.detected, true);
      assert.equal(active.inputReflectionSurface.detected, true);

      const weaknesses = extractObservedWeaknesses(passive, active, {
        skipTransportSchemeCheck: true,
        skipDnsChecks: true,
      });
      assert.ok(weaknesses.has('http_trace_enabled'));
      assert.ok(weaknesses.has('cors_origin_reflection'));
      assert.ok(weaknesses.has('exposed_sensitive_file'));
      assert.ok(weaknesses.has('unauthenticated_api_exposure'));
      assert.ok(weaknesses.has('verbose_error_stacktrace'));
      assert.ok(weaknesses.has('unencoded_reflection_surface'));
    } finally {
      await new Promise<void>((resolve) => srv.close(() => resolve()));
    }
  });

  it('runs end-to-end Dedicated Local Security Lab scan -> partial remediation -> full hardening retest', async () => {
    const labDir = fs.mkdtempSync(path.join(os.tmpdir(), 'whitehat-lab-e2e-'));
    const labDb = path.join(labDir, 'lab.sqlite');
    const labApp = createApp({ storePath: labDb, isProduction: false });
    const labSrv = labApp.listen(0, '127.0.0.1');
    await new Promise<void>((resolve) => labSrv.once('listening', () => resolve()));
    const labBase = `http://127.0.0.1:${(labSrv.address() as { port: number }).port}`;

    try {
      const claimRes = await fetch(`${labBase}/api/admin/claim`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password: 'LabAdminPassword!2026' }),
      });
      const { token: admTok } = (await claimRes.json()) as { token: string };

      // 1. Start both Local Lab apps (ShopPulse WebApp & AuthVault API)
      const startWeb = await fetch(`${labBase}/api/admin/lab/start`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${admTok}` },
        body: JSON.stringify({ targetId: 'lab_webapp', profile: 'vulnerable' }),
      });
      assert.equal(startWeb.status, 200);
      const startWebJson = (await startWeb.json()) as { target: { url: string; port: number } };
      assert.ok(startWebJson.target.url.startsWith('http://127.0.0.1:'));

      // External client order endpoint MUST STILL reject the running localhost lab URL!
      const externalSubmitLab = await fetch(`${labBase}/api/orders`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          url: startWebJson.target.url,
          email: 'attacker@example.com',
          authorization: 'Trying to submit internal localhost lab URL via external order.',
          consent: true,
        }),
      });
      assert.equal(externalSubmitLab.status, 400);

      // 2. Scan lab_webapp in vulnerable state with passive + safe active validation
      const scanWeb = await fetch(`${labBase}/api/admin/lab/scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${admTok}` },
        body: JSON.stringify({ targetId: 'lab_webapp', mode: 'safe_active_validation' }),
      });
      assert.equal(scanWeb.status, 200);
      const scanWebJson = (await scanWeb.json()) as {
        report: {
          findings: Array<{
            id: string;
            controlKey: string;
            severity: string;
            confidence?: string;
            affectedComponent?: string;
            verificationStatus?: string;
          }>;
        };
      };
      assert.ok(scanWebJson.report.findings.length >= 6);
      assert.ok(scanWebJson.report.findings.some((f) => f.controlKey === 'http_trace_enabled'));
      assert.ok(scanWebJson.report.findings.some((f) => f.controlKey === 'cors_origin_reflection'));
      assert.ok(scanWebJson.report.findings.some((f) => f.controlKey === 'exposed_sensitive_file'));
      assert.ok(
        scanWebJson.report.findings.every(
          (f) => Boolean(f.confidence) && Boolean(f.affectedComponent) && Boolean(f.verificationStatus),
        ),
      );

      // 3. Switch posture to 'partial' -> run verification re-test -> MUST report partially_fixed!
      const setPartial = await fetch(`${labBase}/api/admin/lab/profile`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${admTok}` },
        body: JSON.stringify({ targetId: 'lab_webapp', profile: 'partial' }),
      });
      assert.equal(setPartial.status, 200);

      const partialRetest = await fetch(`${labBase}/api/admin/lab/retest`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${admTok}` },
        body: JSON.stringify({
          targetId: 'lab_webapp',
          previousReport: scanWebJson.report,
          mode: 'safe_active_validation',
        }),
      });
      assert.equal(partialRetest.status, 200);
      const partialRetestJson = (await partialRetest.json()) as {
        retest: {
          verificationOutcome: string;
          resolvedFindings: string[];
          remainingFindings: string[];
        };
      };
      assert.equal(partialRetestJson.retest.verificationOutcome, 'partially_fixed');
      assert.ok(partialRetestJson.retest.resolvedFindings.length > 0);
      assert.ok(partialRetestJson.retest.remainingFindings.length > 0);

      // 4. Switch posture to 'hardened' -> run verification re-test -> MUST verify all_verified_fixed!
      await fetch(`${labBase}/api/admin/lab/profile`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${admTok}` },
        body: JSON.stringify({ targetId: 'lab_webapp', profile: 'hardened' }),
      });

      const hardenedRetest = await fetch(`${labBase}/api/admin/lab/retest`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${admTok}` },
        body: JSON.stringify({
          targetId: 'lab_webapp',
          previousReport: scanWebJson.report,
          mode: 'safe_active_validation',
        }),
      });
      assert.equal(hardenedRetest.status, 200);
      const hardenedRetestJson = (await hardenedRetest.json()) as {
        retest: {
          verificationOutcome: string;
          resolvedFindings: string[];
          remainingFindings: string[];
        };
      };
      assert.equal(hardenedRetestJson.retest.verificationOutcome, 'all_verified_fixed');
      assert.equal(hardenedRetestJson.retest.remainingFindings.length, 0);

      // 5. Start & scan lab_api (AuthVault API Gateway) and confirm unauthenticated export + null CORS detected
      const startApi = await fetch(`${labBase}/api/admin/lab/start`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${admTok}` },
        body: JSON.stringify({ targetId: 'lab_api', profile: 'vulnerable' }),
      });
      assert.equal(startApi.status, 200);

      const scanApi = await fetch(`${labBase}/api/admin/lab/scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${admTok}` },
        body: JSON.stringify({ targetId: 'lab_api', mode: 'safe_active_validation' }),
      });
      assert.equal(scanApi.status, 200);
      const scanApiJson = (await scanApi.json()) as {
        report: { findings: Array<{ controlKey: string }> };
      };
      assert.ok(scanApiJson.report.findings.some((f) => f.controlKey === 'unauthenticated_api_exposure'));
      assert.ok(scanApiJson.report.findings.some((f) => f.controlKey === 'cors_origin_reflection'));
    } finally {
      await (labApp.locals.lab as LocalSecurityLab).stopAll();
      (labApp.locals.store as PersistentStore).close();
      await new Promise<void>((resolve) => labSrv.close(() => resolve()));
      fs.rmSync(labDir, { recursive: true, force: true });
    }
  });
});
