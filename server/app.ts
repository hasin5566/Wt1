import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import express, { type NextFunction, type Request, type Response } from 'express';
import JSZip from 'jszip';
import {
  runSafeActiveValidation,
  type ActiveValidationTelemetry,
} from './activeValidator.ts';
import {
  buildEvidenceBasedReportFromTelemetry,
  runAiRetestComparison,
  runAiSecurityAudit,
  verifyFindingsAgainstTelemetry,
  verifyRetestFindingsIndividually,
} from './aiAudit.ts';
import { LocalSecurityLab, type LabAppId, type LabPostureProfile } from './lab.ts';
import { dispatchNotificationItem, isMailProviderConfigured } from './mailer.ts';
import { getTronConfig, verifyTronTrc20Payment } from './paymentVerifier.ts';
import {
  assertTargetAllowedByAllowlist,
  didSecurityPostureChange,
  runPassiveSecurityScan,
  verifyDomainOwnership,
  type PassiveAuditTelemetry,
} from './scanner.ts';
import {
  formatSafeReportText,
  generateRandomToken,
  hashAccessToken,
  hashPassword,
  revokeAdminToken,
  sanitizeMultiLineText,
  sanitizeSingleLineText,
  signAdminToken,
  validateAdminPasswordStrength,
  validateAllowlistPattern,
  validateEmail,
  validateTargetUrl,
  validateTronAddress,
  validateTxid,
  verifyAccessToken,
  verifyAdminToken,
  verifyEnvPasscode,
  verifyPassword,
  type AdminTokenPayload,
} from './security.ts';
import {
  FIXED_ORDER_PRICE_USD,
  PersistentStore,
  REMEDIATION_PACKAGES,
  type AssessmentMode,
  type NotificationOutboxItem,
  type OrderRecord,
  type RemediationRecord,
  type ScopeAllowlistEntry,
  type SecurityReport,
} from './store.ts';

export interface AuditServiceHandlers {
  verifyOwnership: typeof verifyDomainOwnership;
  scan: typeof runPassiveSecurityScan;
  activeValidate: typeof runSafeActiveValidation;
  aiAudit: typeof runAiSecurityAudit;
  aiRetest: typeof runAiRetestComparison;
  verifyBlockchainTx: typeof verifyTronTrc20Payment;
  dispatchNotification: typeof dispatchNotificationItem;
}

export interface CreateAppOptions {
  storePath?: string;
  isProduction?: boolean;
  auditHandlers?: Partial<AuditServiceHandlers>;
}

interface RateBucket {
  count: number;
  resetAt: number;
}

function createRateLimiter(maxRequests: number, windowMs: number, maxBuckets = 5000) {
  const buckets = new Map<string, RateBucket>();
  return (req: Request, res: Response, next: NextFunction) => {
    const ip = req.ip || req.socket.remoteAddress || 'unknown';
    const now = Date.now();
    if (buckets.size >= maxBuckets) {
      for (const [key, bucket] of buckets.entries()) {
        if (now > bucket.resetAt) {
          buckets.delete(key);
        }
      }
      if (buckets.size >= maxBuckets) {
        const oldestKey = buckets.keys().next().value;
        if (oldestKey) buckets.delete(oldestKey);
      }
    }
    const existing = buckets.get(ip);
    if (!existing || now > existing.resetAt) {
      buckets.set(ip, { count: 1, resetAt: now + windowMs });
      return next();
    }
    if (existing.count >= maxRequests) {
      const retryAfterSec = Math.max(1, Math.ceil((existing.resetAt - now) / 1000));
      res.setHeader('Retry-After', String(retryAfterSec));
      return res.status(429).json({ error: 'Too many requests. Please try again later.' });
    }
    existing.count += 1;
    return next();
  };
}

function serializeOrderForClient(order: OrderRecord) {
  return {
    id: order.id,
    url: order.url,
    hostname: order.hostname,
    email: order.email,
    name: order.name,
    authorization: order.authorization,
    verifyToken: order.verifyToken,
    ownershipVerified: order.ownershipVerified,
    ownershipVerifiedAt: order.ownershipVerifiedAt,
    ownershipMethod: order.ownershipMethod,
    ownershipDetail: order.ownershipDetail,
    testingAuthorized: order.testingAuthorized,
    testingAuthorizedAt: order.testingAuthorizedAt,
    authorizationVerified: order.ownershipVerified && order.testingAuthorized,
    authorizationVerifiedAt: order.authorizationVerifiedAt,
    authorizationNotes: order.authorizationNotes,
    assessmentMode: order.assessmentMode,
    allowSafeActiveChecks: order.allowSafeActiveChecks,
    amount: order.amount,
    txid: order.txid,
    txSubmittedAt: order.txSubmittedAt,
    status: order.status,
    rejectionReason: order.rejectionReason,
    created: order.created,
    paidAt: order.paidAt,
    verificationMethod: order.verificationMethod,
    paymentVerification: order.paymentVerification,
    telemetry: order.telemetry,
    activeValidation: order.activeValidation,
    auditError: order.auditError,
    report: order.report,
    remediation: order.remediation,
    remediations: order.remediations,
    retest: order.retest,
  };
}

function getBearerToken(req: Request): string | null {
  const header = req.header('authorization');
  if (!header) return null;
  const match = /^Bearer\s+(.+)$/i.exec(header.trim());
  return match ? match[1].trim() : null;
}

function getConfiguredEnvPasscode(): string {
  return typeof process.env.ADMIN_PASSCODE === 'string' ? process.env.ADMIN_PASSCODE.trim() : '';
}

function isGeminiConfigured(): boolean {
  const key = process.env.GEMINI_API_KEY?.trim();
  return Boolean(key && key !== 'MY_GEMINI_API_KEY');
}

function isTxidUsedElsewhere(orders: OrderRecord[], normalizedTxid: string, excludeOrderId?: string): boolean {
  for (const o of orders) {
    if (o.id !== excludeOrderId && o.txid && o.txid.toLowerCase() === normalizedTxid) {
      return true;
    }
    if (o.remediation?.txid && o.remediation.txid.toLowerCase() === normalizedTxid) {
      return true;
    }
    if (Array.isArray(o.remediations)) {
      for (const rem of o.remediations) {
        if (rem.txid && rem.txid.toLowerCase() === normalizedTxid) {
          return true;
        }
      }
    }
  }
  return false;
}

export function createApp(options: CreateAppOptions = {}) {
  const isProd = options.isProduction ?? process.env.NODE_ENV === 'production';
  const defaultStorePath = process.env.SQLITE_DB_PATH?.trim() || 'data/store.sqlite';
  const resolvedStoreArg = options.storePath ?? defaultStorePath;
  const store = new PersistentStore(resolvedStoreArg);
  const handlers: AuditServiceHandlers = {
    verifyOwnership: options.auditHandlers?.verifyOwnership ?? verifyDomainOwnership,
    scan: options.auditHandlers?.scan ?? runPassiveSecurityScan,
    activeValidate: options.auditHandlers?.activeValidate ?? runSafeActiveValidation,
    aiAudit: options.auditHandlers?.aiAudit ?? runAiSecurityAudit,
    aiRetest: options.auditHandlers?.aiRetest ?? runAiRetestComparison,
    verifyBlockchainTx: options.auditHandlers?.verifyBlockchainTx ?? verifyTronTrc20Payment,
    dispatchNotification: options.auditHandlers?.dispatchNotification ?? dispatchNotificationItem,
  };
  const lab = new LocalSecurityLab();
  const app = express();
  app.locals.store = store;
  app.locals.lab = lab;

  app.disable('x-powered-by');
  app.set('trust proxy', 1);

  // Security response headers (without X-Frame-Options so iframe preview remains functional)
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    const scriptSrc = isProd ? "'self'" : "'self' 'unsafe-inline'";
    res.setHeader(
      'Content-Security-Policy',
      [
        "default-src 'self'",
        `script-src ${scriptSrc}`,
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
        "font-src 'self' https://fonts.gstatic.com",
        "img-src 'self' data:",
        "connect-src 'self'",
        "object-src 'none'",
        "base-uri 'self'",
        "form-action 'self'",
      ].join('; '),
    );
    next();
  });

  // Block public access to legacy prototype files and server data directory
  app.use((req, res, next) => {
    const cleanPath = req.path.toLowerCase();
    if (cleanPath.startsWith('/assets/aistudio') || cleanPath.startsWith('/data')) {
      return res.status(404).send('Not found');
    }
    return next();
  });

  // Reject cross-origin state-changing API requests (defense-in-depth alongside Bearer auth)
  app.use('/api', (req, res, next) => {
    if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) {
      const origin = req.header('origin');
      if (origin) {
        const allowedHosts = new Set<string>();
        const directHost = req.header('host');
        if (directHost) allowedHosts.add(directHost.trim().toLowerCase());

        const forwardedHost = req.header('x-forwarded-host');
        if (forwardedHost) {
          for (const part of forwardedHost.split(',')) {
            const trimmed = part.trim().toLowerCase();
            if (trimmed) allowedHosts.add(trimmed);
          }
        }

        const appUrl = process.env.APP_URL;
        if (appUrl) {
          try {
            const appHost = new URL(appUrl).host.toLowerCase();
            allowedHosts.add(appHost);
            if (appHost.startsWith('ais-dev-')) {
              allowedHosts.add(appHost.replace(/^ais-dev-/, 'ais-pre-'));
            } else if (appHost.startsWith('ais-pre-')) {
              allowedHosts.add(appHost.replace(/^ais-pre-/, 'ais-dev-'));
            }
          } catch {
            // Ignore invalid APP_URL
          }
        }

        try {
          const originHost = new URL(origin).host.toLowerCase();
          if (allowedHosts.size > 0 && !allowedHosts.has(originHost)) {
            return res.status(403).json({ error: 'Cross-origin mutation rejected.' });
          }
        } catch {
          return res.status(403).json({ error: 'Invalid Origin header.' });
        }
      }
    }
    res.setHeader('Cache-Control', 'no-store');
    return next();
  });

  app.use(express.json({ limit: '32kb' }));

  app.use((err: unknown, _req: Request, res: Response, next: NextFunction) => {
    if (err instanceof SyntaxError && 'body' in err) {
      return res.status(400).json({ error: 'Malformed JSON payload.' });
    }
    return next(err);
  });

  // Public health & readiness endpoint (does not expose secrets or customer data)
  app.get('/api/health', (_req, res) => {
    if (store.isCorrupted()) {
      return res.status(503).json({
        ok: false,
        status: 'degraded',
        database: 'corrupted',
        timestamp: new Date().toISOString(),
      });
    }
    const integrity = store.checkIntegrity();
    if (!integrity.ok) {
      return res.status(503).json({
        ok: false,
        status: 'degraded',
        database: 'error',
        timestamp: new Date().toISOString(),
      });
    }
    return res.json({
      ok: true,
      status: 'healthy',
      database: 'sqlite',
      timestamp: new Date().toISOString(),
    });
  });

  const authLimiter = createRateLimiter(12, 15 * 60 * 1000);
  const adminLimiter = createRateLimiter(120, 15 * 60 * 1000);
  const zipExportLimiter = createRateLimiter(10, 15 * 60 * 1000);
  const orderCreateLimiter = createRateLimiter(20, 15 * 60 * 1000);
  const orderActionLimiter = createRateLimiter(40, 15 * 60 * 1000);
  const scanActionLimiter = createRateLimiter(15, 15 * 60 * 1000);

  // Fail closed when the persistent store is corrupted — never allow empty store fallback or admin re-claim
  app.use('/api', (_req, res, next) => {
    if (store.isCorrupted()) {
      return res.status(503).json({
        error: 'Database store is corrupted or unreadable. Service locked fail-closed until store recovery.',
        corrupted: true,
        authMode: 'locked_corrupted',
        authenticated: false,
      });
    }
    return next();
  });

  function verifyAppAdminToken(token: string | null): AdminTokenPayload | null {
    if (!token) return null;
    const payload = verifyAdminToken(token);
    if (!payload) return null;
    if (store.isTokenRevoked(payload.jti, Date.now())) {
      return null;
    }
    return payload;
  }

  function requireAdmin(req: Request, res: Response, next: NextFunction) {
    const payload = verifyAppAdminToken(getBearerToken(req));
    if (!payload) {
      return res.status(401).json({ error: 'Administrator authentication required.' });
    }
    res.locals.adminPayload = payload;
    return next();
  }

  async function queueAndSendNotification(
    recipientEmail: string,
    orderId: string,
    event: NotificationOutboxItem['event'],
    note: string,
  ): Promise<void> {
    const item = store.queueNotification(recipientEmail, orderId, event, note);
    if (!item) return;
    if (isMailProviderConfigured()) {
      item.deliveryState = await handlers.dispatchNotification(item);
    }
  }

  function verifyOrderScopeAgainstAllowlist(
    order: OrderRecord,
    requireActive: boolean,
  ): { ok: true } | { ok: false; error: string } {
    const state = store.getState();
    const literalIp = net.isIP(order.hostname) !== 0 ? order.hostname : null;
    const directCheck = assertTargetAllowedByAllowlist(
      order.hostname,
      literalIp,
      state.allowlist,
      requireActive,
    );
    if (directCheck.allowed) {
      return { ok: true };
    }
    const nowMs = Date.now();
    const hasActiveNetworkRule = state.allowlist.some(
      (e) =>
        e.active &&
        (e.kind === 'ipv4' || e.kind === 'ipv6' || e.kind === 'cidr') &&
        (!e.expiresAt || Date.parse(e.expiresAt) > nowMs) &&
        e.verifiedOwnership &&
        e.testingAuthorized &&
        (!requireActive || e.allowSafeActiveChecks),
    );
    if (!literalIp && hasActiveNetworkRule) {
      return { ok: true };
    }
    return { ok: false, error: directCheck.reason };
  }

  async function executeAuthorizedAudit(
    order: OrderRecord,
    extraNotes = '',
    reportLink = '',
  ): Promise<{ ok: true; report: SecurityReport } | { ok: false; error: string; statusCode?: number }> {
    if (!order.paidAt) {
      return { ok: false, error: 'Payment must be confirmed before running security audit.', statusCode: 409 };
    }
    if (!order.ownershipVerified) {
      return { ok: false, error: 'Domain ownership must be verified before running security audit.', statusCode: 409 };
    }
    if (!order.testingAuthorized) {
      return {
        ok: false,
        error: 'Explicit testing authorization scope must be approved before running security audit.',
        statusCode: 409,
      };
    }

    const wantActive = order.allowSafeActiveChecks;
    const scopeCheck = verifyOrderScopeAgainstAllowlist(order, wantActive);
    if (!scopeCheck.ok) {
      order.auditError = sanitizeSingleLineText(scopeCheck.error, 400);
      store.addAudit('system', 'scope_allowlist_blocked', order.id, order.auditError);
      store.save();
      return { ok: false, error: scopeCheck.error, statusCode: 403 };
    }

    try {
      const state = store.getState();
      const telemetry: PassiveAuditTelemetry = await handlers.scan(order.url, {
        allowlist: state.allowlist,
      });
      order.telemetry = telemetry;

      let activeValidation: ActiveValidationTelemetry | null = null;
      if (wantActive) {
        activeValidation = await handlers.activeValidate(order.url, telemetry, {
          allowlist: state.allowlist,
        });
      }
      order.activeValidation = activeValidation;

      const rawReport = await handlers.aiAudit(
        telemetry,
        order.authorization,
        extraNotes,
        activeValidation,
      );
      const { verifiedFindings, rejectedHallucinations } = verifyFindingsAgainstTelemetry(
        rawReport.findings || [],
        telemetry,
        activeValidation,
      );
      const report: SecurityReport = {
        ...rawReport,
        assessmentMode: wantActive ? 'safe_active_validation' : 'passive_zap_baseline',
        reportLink,
        findings: verifiedFindings,
        ...(rejectedHallucinations.length > 0 ? { rejectedHallucinations } : {}),
      };
      if (rejectedHallucinations.length > 0) {
        store.addAudit(
          'system',
          'ai_hallucinations_rejected',
          order.id,
          `Filtered ${rejectedHallucinations.length} unverified AI finding(s) lacking telemetry evidence.`,
        );
      }
      order.report = report;
      order.auditError = '';
      order.status = 'report_prepared';
      store.addAudit(
        'system',
        'ai_audit_completed',
        order.id,
        `Completed ${wantActive ? 'passive + safe active' : 'passive baseline'} scan & verified AI audit (${report.overallRiskRating || 'Rated'}, ${verifiedFindings.length} verified findings).`,
      );
      await queueAndSendNotification(
        order.email,
        order.id,
        'report_ready',
        'AI-assisted authorized security audit report is ready for download.',
      );
      store.save();
      return { ok: true, report };
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Security audit execution failed.';
      order.auditError = sanitizeSingleLineText(message, 400);
      store.addAudit('system', 'ai_audit_failed', order.id, order.auditError);
      store.save();
      return { ok: false, error: order.auditError, statusCode: 502 };
    }
  }

  async function finalizeOrderPaymentConfirmation(
    order: OrderRecord,
    method: 'blockchain_auto' | 'admin_manual',
    verificationRecord: NonNullable<OrderRecord['paymentVerification']>,
  ): Promise<{ triggered: boolean; ok?: boolean; error?: string }> {
    const now = new Date().toISOString();
    order.status = 'payment_confirmed';
    order.paidAt = now;
    order.rejectionReason = '';
    order.verificationMethod = method;
    order.paymentVerification = verificationRecord;

    store.addAudit(
      method === 'blockchain_auto' ? 'system' : 'admin',
      'payment_confirmed',
      order.id,
      `Confirmed $${order.amount} payment via ${method} (TXID ${order.txid.slice(0, 12)}...).`,
    );
    await queueAndSendNotification(
      order.email,
      order.id,
      'payment_confirmed',
      method === 'blockchain_auto'
        ? 'USDT TRC20 payment verified on-chain; initiating authorized AI audit once ownership and testing scope are verified.'
        : 'Payment confirmed manually by administrator; initiating authorized AI audit once ownership and testing scope are verified.',
    );

    if (!order.ownershipVerified) {
      const ownership = await handlers.verifyOwnership(order.url, order.hostname, order.verifyToken);
      if (ownership.verified) {
        order.ownershipVerified = true;
        order.ownershipVerifiedAt = now;
        order.ownershipMethod = ownership.method;
        order.ownershipDetail = ownership.detail;
        order.authorizationVerified = order.ownershipVerified && order.testingAuthorized;
        if (order.authorizationVerified) {
          order.authorizationVerifiedAt = now;
          store.ensureOrderAllowlistEntry(order);
        }
        store.addAudit('system', 'ownership_verified_live', order.id, ownership.detail);
      }
    }
    store.save();

    if (order.ownershipVerified && order.testingAuthorized) {
      const result = await executeAuthorizedAudit(order);
      return result.ok
        ? { triggered: true, ok: true }
        : { triggered: true, ok: false, error: result.error };
    }
    return { triggered: false };
  }

  // Public config (no secrets)
  app.get('/api/config', (_req, res) => {
    const state = store.getState();
    const tronCfg = getTronConfig();
    res.json({
      priceUsd: FIXED_ORDER_PRICE_USD,
      walletAddress: state.walletAddress,
      paymentNetwork: `USDT (TRC20 · ${tronCfg.network})`,
      mailConfigured: isMailProviderConfigured(),
      blockchainAutoVerify: tronCfg.autoVerifyEnabled,
      tronNetwork: tronCfg.network,
      geminiConfigured: isGeminiConfigured(),
      remediationPackages: Object.values(REMEDIATION_PACKAGES),
    });
  });

  // Admin auth status
  app.get('/api/admin/status', adminLimiter, (req, res) => {
    const state = store.getState();
    const envPasscode = getConfiguredEnvPasscode();
    const authMode = envPasscode
      ? 'env'
      : state.adminPasswordHash
        ? 'claimed'
        : 'unclaimed';
    const authenticated = Boolean(verifyAppAdminToken(getBearerToken(req)));
    const claimTokenRequired = Boolean(process.env.ADMIN_CLAIM_TOKEN?.trim()) && authMode === 'unclaimed';
    res.json({ authMode, authenticated, claimTokenRequired });
  });

  // One-time first-run admin setup/claim when ADMIN_PASSCODE is unset
  app.post('/api/admin/claim', authLimiter, (req, res) => {
    const state = store.getState();
    if (getConfiguredEnvPasscode()) {
      return res.status(409).json({
        error: 'Admin passcode is already managed via environment configuration.',
      });
    }
    if (state.adminPasswordHash) {
      return res.status(409).json({
        error: 'Admin access has already been claimed. Sign in with your password.',
      });
    }

    const requiredClaimToken = process.env.ADMIN_CLAIM_TOKEN?.trim() || '';
    if (requiredClaimToken) {
      const providedClaimToken =
        typeof req.body?.claimToken === 'string' ? req.body.claimToken.trim() : '';
      if (!providedClaimToken || !verifyEnvPasscode(providedClaimToken, requiredClaimToken)) {
        return res.status(403).json({ error: 'Valid setup claim token is required.' });
      }
    }

    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    const strength = validateAdminPasswordStrength(password);
    if (!strength.ok) {
      return res.status(400).json({ error: strength.error });
    }

    const claimedAt = new Date().toISOString();
    const passwordHash = hashPassword(password);
    const wonClaim = store.claimAdminOnce(passwordHash, claimedAt);
    if (!wonClaim) {
      return res.status(409).json({
        error: 'Admin access has already been claimed. Sign in with your password.',
      });
    }

    store.addAudit('admin', 'admin_claimed', null, 'Initial administrator credentials claimed.');
    store.save();

    const session = signAdminToken();
    return res.status(201).json({ token: session.token, expiresAt: session.expiresAt });
  });

  // Admin login
  app.post('/api/admin/login', authLimiter, (req, res) => {
    const state = store.getState();
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    if (!password || password.length > 128) {
      return res.status(400).json({ error: 'Password is required.' });
    }

    const envPasscode = getConfiguredEnvPasscode();
    let valid = false;
    if (envPasscode) {
      valid = verifyEnvPasscode(password, envPasscode);
    } else if (state.adminPasswordHash) {
      valid = verifyPassword(password, state.adminPasswordHash);
    } else {
      return res.status(409).json({
        error: 'Admin access has not been claimed yet. Complete first-run setup first.',
      });
    }

    if (!valid) {
      store.addAudit('system', 'admin_login_failed', null, 'Rejected invalid admin sign-in attempt.');
      store.save();
      return res.status(401).json({ error: 'Invalid administrator credentials.' });
    }

    store.addAudit('admin', 'admin_login', null, 'Administrator authenticated.');
    store.save();
    const session = signAdminToken();
    return res.json({ token: session.token, expiresAt: session.expiresAt });
  });

  // Admin logout (revokes current session token immediately and persists revocation in SQLite)
  app.post('/api/admin/logout', adminLimiter, requireAdmin, (_req, res) => {
    const payload = res.locals.adminPayload as AdminTokenPayload | undefined;
    if (payload) {
      revokeAdminToken(payload.jti, payload.exp);
      store.recordRevokedToken(payload.jti, payload.exp);
    }
    store.addAudit('admin', 'admin_logout', null, 'Administrator session revoked on logout.');
    store.save();
    return res.json({ ok: true });
  });

  // Client creates a security review order (server assigns fixed price, ID, and secret access token)
  app.post('/api/orders', orderCreateLimiter, async (req, res) => {
    const urlCheck = validateTargetUrl(req.body?.url);
    if (!urlCheck.ok) {
      return res.status(400).json({ error: urlCheck.error });
    }

    const email = validateEmail(req.body?.email);
    if (!email) {
      return res.status(400).json({ error: 'Enter a valid contact email address.' });
    }

    const name = sanitizeSingleLineText(req.body?.name, 120);
    const authorization = sanitizeMultiLineText(req.body?.authorization, 2000);
    if (authorization.length < 20) {
      return res.status(400).json({
        error: 'Provide at least 20 characters explaining ownership or written authorization scope.',
      });
    }

    if (req.body?.consent !== true) {
      return res.status(400).json({
        error: 'Explicit authorization and non-invasive scope consent is required.',
      });
    }

    const requestedMode: AssessmentMode =
      req.body?.assessmentMode === 'safe_active_validation'
        ? 'safe_active_validation'
        : 'passive_zap_baseline';

    const state = store.getState();
    const id = `WH-${crypto.randomBytes(5).toString('hex').toUpperCase()}`;
    const clientToken = generateRandomToken(24);
    const verifyToken = `whitehat-verify=${generateRandomToken(12)}`;
    const now = new Date().toISOString();

    const record: OrderRecord = {
      id,
      url: urlCheck.url,
      hostname: urlCheck.hostname,
      email,
      name,
      authorization,
      consentAcceptedAt: now,
      verifyToken,
      ownershipVerified: false,
      ownershipVerifiedAt: null,
      ownershipMethod: 'none',
      ownershipDetail: '',
      testingAuthorized: false,
      testingAuthorizedAt: null,
      authorizationVerified: false,
      authorizationVerifiedAt: null,
      authorizationNotes: '',
      assessmentMode: requestedMode,
      allowSafeActiveChecks: false,
      amount: FIXED_ORDER_PRICE_USD,
      txid: '',
      txSubmittedAt: null,
      status: 'awaiting_payment',
      rejectionReason: '',
      created: now,
      paidAt: null,
      verificationMethod: 'none',
      paymentVerification: null,
      clientTokenHash: hashAccessToken(clientToken),
      telemetry: null,
      activeValidation: null,
      auditError: '',
      report: null,
      remediation: null,
      remediations: [],
      retest: null,
    };

    state.orders.unshift(record);
    store.addAudit('client', 'order_created', id, `Order created for ${urlCheck.hostname} ($${FIXED_ORDER_PRICE_USD}).`);
    await queueAndSendNotification(
      email,
      id,
      'order_created',
      'Order created; awaiting USDT TRC20 transfer and TXID submission.',
    );
    store.save();

    return res.status(201).json({
      order: serializeOrderForClient(record),
      clientToken,
      walletAddress: state.walletAddress,
    });
  });

  // Helper to authorize either admin or the specific order's client access token
  function authorizeOrderViewer(req: Request, res: Response): OrderRecord | null {
    const orderId = sanitizeSingleLineText(req.params.id, 40).toUpperCase();
    const state = store.getState();
    const order = state.orders.find((o) => o.id === orderId);

    const bearer = getBearerToken(req);
    if (bearer && verifyAppAdminToken(bearer)) {
      if (!order) {
        res.status(404).json({ error: 'Order not found.' });
        return null;
      }
      return order;
    }

    const orderToken = (req.header('x-order-token') || '').trim();
    if (!orderToken) {
      res.status(401).json({ error: 'Order access token required.' });
      return null;
    }

    if (!order || !verifyAccessToken(orderToken, order.clientTokenHash)) {
      res.status(403).json({ error: 'Invalid order ID or access token.' });
      return null;
    }

    return order;
  }

  // Client or admin views a single order
  app.get('/api/orders/:id', orderActionLimiter, (req, res) => {
    const order = authorizeOrderViewer(req, res);
    if (!order) return;
    res.json({ order: serializeOrderForClient(order) });
  });

  // Client or admin runs automated live DNS TXT / .well-known domain ownership check ONLY (never grants testing scope)
  app.post('/api/orders/:id/check-ownership', scanActionLimiter, async (req, res) => {
    const order = authorizeOrderViewer(req, res);
    if (!order) return;

    if (order.ownershipVerified) {
      return res.json({
        verified: true,
        method: order.ownershipMethod,
        detail: order.ownershipDetail || 'Domain ownership is already verified.',
        order: serializeOrderForClient(order),
      });
    }

    const result = await handlers.verifyOwnership(order.url, order.hostname, order.verifyToken);
    if (result.verified) {
      const now = new Date().toISOString();
      order.ownershipVerified = true;
      order.ownershipVerifiedAt = now;
      order.ownershipMethod = result.method;
      order.ownershipDetail = result.detail;
      order.authorizationVerified = order.ownershipVerified && order.testingAuthorized;
      if (order.authorizationVerified && !order.authorizationVerifiedAt) {
        order.authorizationVerifiedAt = now;
        store.ensureOrderAllowlistEntry(order);
      }
      store.addAudit('system', 'ownership_verified_live', order.id, result.detail);
      store.save();
    } else {
      order.ownershipDetail = result.detail;
      store.addAudit('system', 'ownership_check_not_found', order.id, result.detail);
      store.save();
    }

    return res.json({
      verified: result.verified,
      method: result.method,
      detail: result.detail,
      order: serializeOrderForClient(order),
    });
  });

  // Client submits TRON TRC20 TXID for their order (with atomic SQLite duplicate lock + optional TronGrid auto-verification)
  app.post('/api/orders/:id/txid', orderActionLimiter, async (req, res) => {
    const order = authorizeOrderViewer(req, res);
    if (!order) return;

    if (order.status !== 'awaiting_payment' && order.status !== 'payment_rejected') {
      return res.status(409).json({
        error: 'Transaction reference can only be submitted while awaiting payment or after rejection.',
      });
    }

    const rawTxid = typeof req.body?.txid === 'string' ? req.body.txid.trim() : '';
    if (!validateTxid(rawTxid)) {
      return res.status(400).json({
        error: 'Enter a valid 64-character hexadecimal TRON transaction hash (TXID).',
      });
    }

    const normalizedTxid = rawTxid.toLowerCase();
    const state = store.getState();
    if (
      isTxidUsedElsewhere(state.orders, normalizedTxid, order.id) ||
      !store.registerTxidAtomic(normalizedTxid, 'order', order.id, order.id)
    ) {
      store.addAudit(
        'system',
        'duplicate_txid_blocked',
        order.id,
        'Rejected duplicate TXID already bound to another order or remediation.',
      );
      store.save();
      return res.status(409).json({
        error: 'This transaction reference has already been used.',
      });
    }

    order.txid = normalizedTxid;
    order.txSubmittedAt = new Date().toISOString();
    order.status = 'payment_pending';
    order.rejectionReason = '';
    order.verificationMethod = 'none';
    order.paymentVerification = null;
    store.addAudit('client', 'txid_submitted', order.id, 'TXID submitted for verification.');
    store.save();

    let auditAutoResult: { triggered: boolean; ok?: boolean; error?: string } | undefined;
    if (getTronConfig().autoVerifyEnabled) {
      const check = await handlers.verifyBlockchainTx({
        txid: normalizedTxid,
        expectedWallet: state.walletAddress,
        expectedAmountUsd: order.amount,
      });

      if (check.status === 'verified') {
        auditAutoResult = await finalizeOrderPaymentConfirmation(
          order,
          'blockchain_auto',
          check.verification,
        );
      } else if (check.status === 'rejected') {
        order.status = 'payment_rejected';
        order.rejectionReason = check.reason;
        order.verificationMethod = 'blockchain_auto';
        order.paymentVerification = check.verification;
        store.addAudit('system', 'blockchain_txid_rejected', order.id, check.reason);
        await queueAndSendNotification(order.email, order.id, 'payment_rejected', check.reason);
        store.save();
      } else {
        store.addAudit('system', 'blockchain_txid_pending_manual', order.id, check.reason);
        store.save();
      }
    }

    return res.json({
      order: serializeOrderForClient(order),
      ...(auditAutoResult ? { auditAutoResult } : {}),
    });
  });

  // Client requests separate paid remediation service after audit report exists (preserves prior history)
  app.post('/api/orders/:id/remediation/request', orderActionLimiter, async (req, res) => {
    const order = authorizeOrderViewer(req, res);
    if (!order) return;
    if (!order.report) {
      return res.status(409).json({
        error: 'Complete the initial security audit report before requesting paid remediation.',
      });
    }

    if (
      order.remediation &&
      ['awaiting_payment', 'payment_pending', 'in_progress'].includes(order.remediation.status)
    ) {
      return res.status(409).json({
        error: 'An active remediation request already exists on this order. Complete or resolve it before submitting another request.',
      });
    }

    const pkgKey =
      req.body?.packageId === 'full_hardening'
        ? 'full_hardening'
        : req.body?.packageId === 'headers_tls'
          ? 'headers_tls'
          : null;
    if (!pkgKey) {
      return res.status(400).json({ error: 'Select a valid remediation package (headers_tls or full_hardening).' });
    }
    const pkg = REMEDIATION_PACKAGES[pkgKey];
    const notes = sanitizeMultiLineText(req.body?.notes, 1000) || `Client requested ${pkg.label}.`;
    const now = new Date().toISOString();

    const newRecord: RemediationRecord = {
      id: `REM-${crypto.randomBytes(4).toString('hex').toUpperCase()}`,
      packageId: pkg.id,
      packageLabel: pkg.label,
      amountUsd: pkg.amountUsd,
      notes,
      txid: '',
      status: 'awaiting_payment',
      requestedAt: now,
      paidAt: null,
      verificationMethod: 'none',
      paymentVerification: null,
      completedAt: null,
      completionSummary: '',
      rejectionReason: '',
      history: [
        {
          timestamp: now,
          actor: 'client',
          status: 'awaiting_payment',
          note: `Requested ${pkg.label} ($${pkg.amountUsd} USD): ${notes}`,
        },
      ],
    };

    order.remediations.unshift(newRecord);
    order.remediation = newRecord;
    store.addAudit(
      'client',
      'remediation_requested',
      order.id,
      `Requested ${pkg.label} (${newRecord.id}, $${pkg.amountUsd} USD).`,
    );
    await queueAndSendNotification(
      order.email,
      order.id,
      'remediation_requested',
      `Remediation package (${pkg.label}, $${pkg.amountUsd}) awaiting USDT TRC20 TXID.`,
    );
    store.save();

    return res.status(201).json({ order: serializeOrderForClient(order) });
  });

  // Client submits USDT TRC20 TXID for current remediation service
  app.post('/api/orders/:id/remediation/txid', orderActionLimiter, async (req, res) => {
    const order = authorizeOrderViewer(req, res);
    if (!order) return;
    const activeRem = order.remediation;
    if (!activeRem) {
      return res.status(404).json({ error: 'No remediation request exists on this order.' });
    }
    if (activeRem.status !== 'awaiting_payment' && activeRem.status !== 'rejected') {
      return res.status(409).json({
        error: 'Remediation TXID can only be submitted while awaiting payment or after rejection.',
      });
    }

    const rawTxid = typeof req.body?.txid === 'string' ? req.body.txid.trim() : '';
    if (!validateTxid(rawTxid)) {
      return res.status(400).json({
        error: 'Enter a valid 64-character hexadecimal TRON transaction hash (TXID).',
      });
    }

    const normalizedTxid = rawTxid.toLowerCase();
    const state = store.getState();
    if (
      isTxidUsedElsewhere(state.orders, normalizedTxid) ||
      !store.registerTxidAtomic(normalizedTxid, 'remediation', order.id, activeRem.id)
    ) {
      store.addAudit('system', 'duplicate_txid_blocked', order.id, 'Rejected duplicate TXID on remediation.');
      store.save();
      return res.status(409).json({ error: 'This transaction reference has already been used.' });
    }

    const now = new Date().toISOString();
    activeRem.txid = normalizedTxid;
    activeRem.status = 'payment_pending';
    activeRem.rejectionReason = '';
    activeRem.verificationMethod = 'none';
    activeRem.paymentVerification = null;
    activeRem.history.push({
      timestamp: now,
      actor: 'client',
      status: 'payment_pending',
      note: 'Client submitted TRON TRC20 TXID for remediation verification.',
      txid: normalizedTxid,
    });
    store.addAudit('client', 'remediation_txid_submitted', order.id, `Remediation TXID submitted (${activeRem.id}).`);
    store.save();

    if (getTronConfig().autoVerifyEnabled) {
      const check = await handlers.verifyBlockchainTx({
        txid: normalizedTxid,
        expectedWallet: state.walletAddress,
        expectedAmountUsd: activeRem.amountUsd,
      });
      const ts = new Date().toISOString();
      if (check.status === 'verified') {
        activeRem.status = 'in_progress';
        activeRem.paidAt = ts;
        activeRem.verificationMethod = 'blockchain_auto';
        activeRem.paymentVerification = check.verification;
        activeRem.history.push({
          timestamp: ts,
          actor: 'system',
          status: 'in_progress',
          note: `On-chain TRON TRC20 payment verified ($${activeRem.amountUsd} USDT).`,
          txid: normalizedTxid,
        });
        store.addAudit('system', 'remediation_payment_confirmed', order.id, `On-chain verified ${activeRem.id}.`);
        store.save();
      } else if (check.status === 'rejected') {
        activeRem.status = 'rejected';
        activeRem.rejectionReason = check.reason;
        activeRem.verificationMethod = 'blockchain_auto';
        activeRem.paymentVerification = check.verification;
        activeRem.history.push({
          timestamp: ts,
          actor: 'system',
          status: 'rejected',
          note: `On-chain verification rejected: ${check.reason}`,
          txid: normalizedTxid,
        });
        store.addAudit('system', 'remediation_payment_rejected', order.id, `${activeRem.id}: ${check.reason}`);
        store.save();
      }
    }

    return res.json({ order: serializeOrderForClient(order) });
  });

  // Authorized post-remediation re-test (client or admin) — independently verifies each prior finding
  app.post('/api/orders/:id/retest', scanActionLimiter, async (req, res) => {
    const order = authorizeOrderViewer(req, res);
    if (!order) return;
    if (!order.paidAt || !order.report || !order.ownershipVerified || !order.testingAuthorized) {
      return res.status(409).json({
        error: 'Confirmed payment, initial report, verified domain ownership, and testing authorization are required before re-testing.',
      });
    }

    const isAdmin = Boolean(verifyAppAdminToken(getBearerToken(req)));
    if (!isAdmin && order.remediation?.status !== 'completed') {
      return res.status(409).json({
        error: 'Client-initiated re-test requires delivered remediation or administrator launch.',
      });
    }

    const wantActive = order.allowSafeActiveChecks;
    const scopeCheck = verifyOrderScopeAgainstAllowlist(order, wantActive);
    if (!scopeCheck.ok) {
      return res.status(403).json({ error: scopeCheck.error });
    }

    try {
      const state = store.getState();
      const currentTelemetry = await handlers.scan(order.url, { allowlist: state.allowlist });
      let currentActive: ActiveValidationTelemetry | null = null;
      if (wantActive) {
        currentActive = await handlers.activeValidate(order.url, currentTelemetry, {
          allowlist: state.allowlist,
        });
      }
      const comparison = await handlers.aiRetest(
        order.report,
        order.telemetry,
        currentTelemetry,
        currentActive,
      );
      const verifiedRetest = verifyRetestFindingsIndividually(
        order.report.findings || [],
        currentTelemetry,
        comparison.summary,
        currentActive,
      );
      const postureChanged =
        verifiedRetest.changesDetected || didSecurityPostureChange(order.telemetry, currentTelemetry);

      order.retest = {
        testedAt: new Date().toISOString(),
        changesDetected: postureChanged,
        verificationOutcome: verifiedRetest.verificationOutcome,
        summary: verifiedRetest.summary,
        findingResults: verifiedRetest.findingResults,
        resolvedFindings: verifiedRetest.resolvedFindings,
        remainingFindings: verifiedRetest.remainingFindings,
        newFindings: verifiedRetest.newFindings,
        telemetry: currentTelemetry,
      };
      if (currentActive) {
        order.activeValidation = currentActive;
      }
      store.addAudit(
        isAdmin ? 'admin' : 'client',
        'retest_completed',
        order.id,
        `Re-test completed (${verifiedRetest.verificationOutcome}: ${verifiedRetest.resolvedFindings.length} resolved, ${verifiedRetest.remainingFindings.length} remaining).`,
      );
      await queueAndSendNotification(
        order.email,
        order.id,
        'retest_completed',
        `Post-remediation verification re-test finished (${verifiedRetest.verificationOutcome}).`,
      );
      store.save();
      return res.json({ order: serializeOrderForClient(order) });
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Re-test execution failed.';
      return res.status(502).json({ error: sanitizeSingleLineText(message, 400) });
    }
  });

  // Download prepared report (authorized client or admin only)
  app.get('/api/orders/:id/report/download', orderActionLimiter, (req, res) => {
    const order = authorizeOrderViewer(req, res);
    if (!order) return;
    if (!order.report) {
      return res.status(404).json({ error: 'Report has not been prepared for this order yet.' });
    }

    const safeFileName = `${order.id.replace(/[^A-Z0-9-]/g, '')}-security-review.txt`;
    const body = formatSafeReportText({
      id: order.id,
      url: order.url,
      hostname: order.hostname,
      email: order.email,
      authorization: order.authorization,
      ownershipVerifiedAt: order.ownershipVerifiedAt,
      testingAuthorizedAt: order.testingAuthorizedAt,
      authorizationVerifiedAt: order.authorizationVerifiedAt,
      verificationMethod: order.verificationMethod,
      assessmentMode: order.assessmentMode,
      report: order.report,
      retest: order.retest,
    });

    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${safeFileName}"`);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    return res.send(body);
  });

  // Admin dashboard data
  app.get('/api/admin/orders', adminLimiter, requireAdmin, (_req, res) => {
    const state = store.getState();
    const paidOrders = state.orders.filter((o) => Boolean(o.paidAt));
    const remediationRevenue = state.orders.reduce(
      (sum, o) =>
        sum +
        (Array.isArray(o.remediations)
          ? o.remediations.reduce((rSum, r) => rSum + (r.paidAt ? r.amountUsd : 0), 0)
          : o.remediation?.paidAt
            ? o.remediation.amountUsd
            : 0),
      0,
    );
    res.json({
      orders: state.orders.map(serializeOrderForClient),
      walletAddress: state.walletAddress,
      stats: {
        totalOrders: state.orders.length,
        confirmedPayments: paidOrders.length,
        verifiedAuthorizations: state.orders.filter((o) => o.ownershipVerified && o.testingAuthorized).length,
        revenueUsd: paidOrders.reduce((sum, o) => sum + o.amount, 0) + remediationRevenue,
      },
      auditLog: state.auditLog.slice(0, 50),
      notifications: state.notifications.slice(0, 50),
    });
  });

  // Admin directly creates an authorized website order / target link (separates ownership vs testing scope)
  app.post('/api/admin/orders', adminLimiter, requireAdmin, (req, res) => {
    const urlCheck = validateTargetUrl(req.body?.url);
    if (!urlCheck.ok) {
      return res.status(400).json({ error: urlCheck.error });
    }

    const email = validateEmail(req.body?.email);
    if (!email) {
      return res.status(400).json({ error: 'Enter a valid client contact email address.' });
    }

    const name = sanitizeSingleLineText(req.body?.name, 120);
    const authorization = sanitizeMultiLineText(req.body?.authorization, 2000);
    if (authorization.length < 10) {
      return res.status(400).json({
        error: 'Provide authorization details (at least 10 characters).',
      });
    }

    const markOwnershipVerified = req.body?.ownershipVerified === true;
    const markTestingAuthorized =
      req.body?.testingAuthorized === true || req.body?.authorizationVerified === true;
    const allowSafeActive =
      markTestingAuthorized &&
      (req.body?.allowSafeActiveChecks === true ||
        req.body?.assessmentMode === 'safe_active_validation');
    const bothVerified = markOwnershipVerified && markTestingAuthorized;
    const state = store.getState();
    const id = `WH-${crypto.randomBytes(5).toString('hex').toUpperCase()}`;
    const clientToken = generateRandomToken(24);
    const verifyToken = `whitehat-verify=${generateRandomToken(12)}`;
    const now = new Date().toISOString();

    const record: OrderRecord = {
      id,
      url: urlCheck.url,
      hostname: urlCheck.hostname,
      email,
      name,
      authorization,
      consentAcceptedAt: now,
      verifyToken,
      ownershipVerified: markOwnershipVerified,
      ownershipVerifiedAt: markOwnershipVerified ? now : null,
      ownershipMethod: markOwnershipVerified ? 'admin_manual' : 'none',
      ownershipDetail: markOwnershipVerified
        ? 'Domain ownership manually attested by administrator.'
        : '',
      testingAuthorized: markTestingAuthorized,
      testingAuthorizedAt: markTestingAuthorized ? now : null,
      authorizationVerified: bothVerified,
      authorizationVerifiedAt: bothVerified ? now : null,
      authorizationNotes: markTestingAuthorized
        ? 'Testing scope approved by administrator upon order creation.'
        : '',
      assessmentMode: allowSafeActive ? 'safe_active_validation' : 'passive_zap_baseline',
      allowSafeActiveChecks: allowSafeActive,
      amount: FIXED_ORDER_PRICE_USD,
      txid: '',
      txSubmittedAt: null,
      status: 'awaiting_payment',
      rejectionReason: '',
      created: now,
      paidAt: null,
      verificationMethod: 'none',
      paymentVerification: null,
      clientTokenHash: hashAccessToken(clientToken),
      telemetry: null,
      activeValidation: null,
      auditError: '',
      report: null,
      remediation: null,
      remediations: [],
      retest: null,
    };

    state.orders.unshift(record);
    if (bothVerified) {
      store.ensureOrderAllowlistEntry(record);
    }
    store.addAudit('admin', 'admin_order_created', id, `Admin added target ${urlCheck.hostname}.`);
    store.save();

    return res.status(201).json({
      order: serializeOrderForClient(record),
      clientToken,
    });
  });

  // Admin explicitly approves testing scope authorization (separate from DNS/.well-known ownership check)
  app.post('/api/admin/orders/:id/verify-authorization', adminLimiter, requireAdmin, (req, res) => {
    const state = store.getState();
    const orderId = sanitizeSingleLineText(req.params.id, 40).toUpperCase();
    const order = state.orders.find((o) => o.id === orderId);
    if (!order) {
      return res.status(404).json({ error: 'Order not found.' });
    }

    const notes = sanitizeSingleLineText(req.body?.notes, 300);
    const confirmOwnership = req.body?.confirmOwnership === true;
    if (confirmOwnership && notes.length < 10) {
      return res.status(400).json({
        error: 'Manual ownership attestation requires at least 10 characters documenting the verified proof.',
      });
    }

    const now = new Date().toISOString();
    order.testingAuthorized = true;
    order.testingAuthorizedAt = order.testingAuthorizedAt || now;
    order.authorizationNotes = notes || 'Written testing scope approved by administrator.';
    if (typeof req.body?.allowSafeActiveChecks === 'boolean') {
      order.allowSafeActiveChecks = req.body.allowSafeActiveChecks;
      order.assessmentMode = req.body.allowSafeActiveChecks
        ? 'safe_active_validation'
        : 'passive_zap_baseline';
    } else if (order.assessmentMode === 'safe_active_validation') {
      order.allowSafeActiveChecks = true;
    }

    if (confirmOwnership && !order.ownershipVerified) {
      order.ownershipVerified = true;
      order.ownershipVerifiedAt = now;
      order.ownershipMethod = 'admin_manual';
      order.ownershipDetail = `Manual ownership verified by admin: ${notes}`;
      store.addAudit('admin', 'ownership_verified_manual', order.id, order.ownershipDetail);
    }

    order.authorizationVerified = order.ownershipVerified && order.testingAuthorized;
    order.authorizationVerifiedAt = order.authorizationVerified ? now : null;
    if (order.authorizationVerified) {
      store.ensureOrderAllowlistEntry(order);
      const allowEntry = state.allowlist.find(
        (e) => e.kind === 'domain' && e.value.toLowerCase() === order.hostname.toLowerCase(),
      );
      if (allowEntry) {
        allowEntry.allowSafeActiveChecks = order.allowSafeActiveChecks;
      }
    }
    store.addAudit(
      'admin',
      'testing_scope_authorized',
      order.id,
      `Approved testing authorization for ${order.hostname} (ownershipVerified=${order.ownershipVerified}, activeChecks=${order.allowSafeActiveChecks}).`,
    );
    store.save();

    return res.json({ order: serializeOrderForClient(order) });
  });

  // Admin performs live TronGrid on-chain TRC20 USDT verification for an order's TXID
  app.post('/api/admin/orders/:id/verify-txid', adminLimiter, requireAdmin, async (req, res) => {
    const state = store.getState();
    const orderId = sanitizeSingleLineText(req.params.id, 40).toUpperCase();
    const order = state.orders.find((o) => o.id === orderId);
    if (!order) {
      return res.status(404).json({ error: 'Order not found.' });
    }
    if (!order.txid || order.status !== 'payment_pending') {
      return res.status(409).json({
        error: 'A pending TRON TXID is required before running blockchain verification.',
      });
    }

    const check = await handlers.verifyBlockchainTx({
      txid: order.txid,
      expectedWallet: state.walletAddress,
      expectedAmountUsd: order.amount,
    });

    if (check.status === 'verified') {
      const auditAutoResult = await finalizeOrderPaymentConfirmation(
        order,
        'blockchain_auto',
        check.verification,
      );
      return res.json({
        verificationStatus: 'verified',
        detail: check.verification.detail,
        order: serializeOrderForClient(order),
        auditAutoResult,
      });
    }

    if (check.status === 'rejected') {
      order.paymentVerification = check.verification;
      store.addAudit('admin', 'blockchain_txid_check_rejected', order.id, check.reason);
      store.save();
      return res.json({
        verificationStatus: 'rejected',
        detail: check.reason,
        order: serializeOrderForClient(order),
      });
    }

    store.addAudit('admin', 'blockchain_txid_check_inconclusive', order.id, check.reason);
    store.save();
    return res.json({
      verificationStatus: check.status,
      detail: check.reason,
      order: serializeOrderForClient(order),
    });
  });

  // Admin confirms payment manually -> checks live ownership if needed -> auto-runs AI audit ONLY if payment + ownership + testing scope are ALL confirmed
  app.post('/api/admin/orders/:id/confirm-payment', adminLimiter, requireAdmin, async (req, res) => {
    const state = store.getState();
    const orderId = sanitizeSingleLineText(req.params.id, 40).toUpperCase();
    const order = state.orders.find((o) => o.id === orderId);
    if (!order) {
      return res.status(404).json({ error: 'Order not found.' });
    }
    if (!order.txid || order.status !== 'payment_pending') {
      return res.status(409).json({
        error: 'Payment can only be confirmed when a valid TXID is pending verification.',
      });
    }

    const now = new Date().toISOString();
    const tronCfg = getTronConfig();
    const auditAutoResult = await finalizeOrderPaymentConfirmation(order, 'admin_manual', {
      method: 'admin_manual',
      verifiedAt: now,
      network: `TRON ${tronCfg.network}`,
      contractAddress: null,
      recipientAddress: state.walletAddress,
      amountUsdt: order.amount,
      confirmedOnChain: null,
      blockNumber: null,
      detail: `Manually confirmed by administrator for $${order.amount} USDT TRC20.`,
    });

    return res.json({
      order: serializeOrderForClient(order),
      auditAutoResult,
    });
  });

  // Admin rejects payment
  app.post('/api/admin/orders/:id/reject-payment', adminLimiter, requireAdmin, async (req, res) => {
    const state = store.getState();
    const orderId = sanitizeSingleLineText(req.params.id, 40).toUpperCase();
    const order = state.orders.find((o) => o.id === orderId);
    if (!order) {
      return res.status(404).json({ error: 'Order not found.' });
    }
    if (order.status === 'report_prepared' || order.paidAt) {
      return res.status(409).json({
        error: 'Cannot reject an order whose payment is already confirmed.',
      });
    }

    const reason =
      sanitizeSingleLineText(req.body?.reason, 300) ||
      'Transaction reference could not be verified for the required $15 USDT TRC20 amount.';
    order.status = 'payment_rejected';
    order.rejectionReason = reason;
    store.addAudit('admin', 'payment_rejected', order.id, reason);
    await queueAndSendNotification(order.email, order.id, 'payment_rejected', reason);
    store.save();

    return res.json({ order: serializeOrderForClient(order) });
  });

  // Admin triggers or regenerates real passive scan + AI audit report
  app.post('/api/admin/orders/:id/report', adminLimiter, scanActionLimiter, requireAdmin, async (req, res) => {
    const state = store.getState();
    const orderId = sanitizeSingleLineText(req.params.id, 40).toUpperCase();
    const order = state.orders.find((o) => o.id === orderId);
    if (!order) {
      return res.status(404).json({ error: 'Order not found.' });
    }
    if (!order.paidAt) {
      return res.status(409).json({ error: 'Payment must be confirmed before running the AI audit.' });
    }
    if (!order.ownershipVerified) {
      return res.status(409).json({
        error: 'Domain ownership must be verified before running the AI audit.',
      });
    }
    if (!order.testingAuthorized) {
      return res.status(409).json({
        error: 'Explicit testing authorization scope must be approved before running the AI audit.',
      });
    }

    let reportLink = '';
    if (typeof req.body?.reportLink === 'string' && req.body.reportLink.trim()) {
      const linkCheck = validateTargetUrl(req.body.reportLink.trim());
      if (!linkCheck.ok) {
        return res.status(400).json({ error: `Invalid report reference link: ${linkCheck.error}` });
      }
      reportLink = linkCheck.url;
    }

    const extraNotes = sanitizeMultiLineText(req.body?.summary, 1000);
    const result = await executeAuthorizedAudit(order, extraNotes, reportLink);
    if (!result.ok) {
      return res
        .status(result.statusCode || 502)
        .json({ error: result.error, order: serializeOrderForClient(order) });
    }

    return res.json({ order: serializeOrderForClient(order) });
  });

  // Admin verifies remediation TXID on TRON TRC20 via TronGrid
  app.post(
    '/api/admin/orders/:id/remediation/verify-txid',
    adminLimiter,
    requireAdmin,
    async (req, res) => {
      const state = store.getState();
      const orderId = sanitizeSingleLineText(req.params.id, 40).toUpperCase();
      const order = state.orders.find((o) => o.id === orderId);
      const activeRem = order?.remediation;
      if (!order || !activeRem) {
        return res.status(404).json({ error: 'Remediation request not found.' });
      }
      if (!activeRem.txid || activeRem.status !== 'payment_pending') {
        return res.status(409).json({ error: 'Remediation TXID must be pending verification.' });
      }

      const check = await handlers.verifyBlockchainTx({
        txid: activeRem.txid,
        expectedWallet: state.walletAddress,
        expectedAmountUsd: activeRem.amountUsd,
      });

      if (check.status === 'verified') {
        const now = new Date().toISOString();
        activeRem.status = 'in_progress';
        activeRem.paidAt = now;
        activeRem.rejectionReason = '';
        activeRem.verificationMethod = 'blockchain_auto';
        activeRem.paymentVerification = check.verification;
        activeRem.history.push({
          timestamp: now,
          actor: 'admin',
          status: 'in_progress',
          note: `On-chain TRON TRC20 payment verified ($${activeRem.amountUsd} USDT).`,
          txid: activeRem.txid,
        });
        store.addAudit(
          'admin',
          'remediation_payment_confirmed',
          order.id,
          `On-chain verified $${activeRem.amountUsd} remediation payment (${activeRem.id}).`,
        );
        store.save();
        return res.json({
          verificationStatus: 'verified',
          detail: check.verification.detail,
          order: serializeOrderForClient(order),
        });
      }

      if (check.status === 'rejected') {
        activeRem.paymentVerification = check.verification;
        store.addAudit('admin', 'remediation_blockchain_rejected', order.id, `${activeRem.id}: ${check.reason}`);
        store.save();
        return res.json({
          verificationStatus: 'rejected',
          detail: check.reason,
          order: serializeOrderForClient(order),
        });
      }

      return res.json({
        verificationStatus: check.status,
        detail: check.reason,
        order: serializeOrderForClient(order),
      });
    },
  );

  // Admin remediation payment confirmation / rejection / completion (appends to immutable remediation history)
  app.post('/api/admin/orders/:id/remediation/confirm-payment', adminLimiter, requireAdmin, (req, res) => {
    const state = store.getState();
    const orderId = sanitizeSingleLineText(req.params.id, 40).toUpperCase();
    const order = state.orders.find((o) => o.id === orderId);
    const activeRem = order?.remediation;
    if (!order || !activeRem) {
      return res.status(404).json({ error: 'Remediation request not found.' });
    }
    if (!activeRem.txid || activeRem.status !== 'payment_pending') {
      return res.status(409).json({ error: 'Remediation TXID must be pending verification.' });
    }
    const now = new Date().toISOString();
    const tronCfg = getTronConfig();
    activeRem.status = 'in_progress';
    activeRem.paidAt = now;
    activeRem.rejectionReason = '';
    activeRem.verificationMethod = 'admin_manual';
    activeRem.paymentVerification = {
      method: 'admin_manual',
      verifiedAt: now,
      network: `TRON ${tronCfg.network}`,
      contractAddress: null,
      recipientAddress: state.walletAddress,
      amountUsdt: activeRem.amountUsd,
      confirmedOnChain: null,
      blockNumber: null,
      detail: `Manually confirmed by administrator for $${activeRem.amountUsd} USDT TRC20.`,
    };
    activeRem.history.push({
      timestamp: now,
      actor: 'admin',
      status: 'in_progress',
      note: `Administrator confirmed $${activeRem.amountUsd} USDT TRC20 payment.`,
      txid: activeRem.txid,
    });
    store.addAudit(
      'admin',
      'remediation_payment_confirmed',
      order.id,
      `Confirmed $${activeRem.amountUsd} remediation payment (${activeRem.id}).`,
    );
    store.save();
    return res.json({ order: serializeOrderForClient(order) });
  });

  app.post('/api/admin/orders/:id/remediation/reject-payment', adminLimiter, requireAdmin, (req, res) => {
    const state = store.getState();
    const orderId = sanitizeSingleLineText(req.params.id, 40).toUpperCase();
    const order = state.orders.find((o) => o.id === orderId);
    const activeRem = order?.remediation;
    if (!order || !activeRem) {
      return res.status(404).json({ error: 'Remediation request not found.' });
    }
    if (activeRem.paidAt) {
      return res.status(409).json({ error: 'Cannot reject an already confirmed remediation payment.' });
    }
    const now = new Date().toISOString();
    const reason =
      sanitizeSingleLineText(req.body?.reason, 300) ||
      'Remediation TXID could not be verified on TRON TRC20.';
    activeRem.status = 'rejected';
    activeRem.rejectionReason = reason;
    activeRem.history.push({
      timestamp: now,
      actor: 'admin',
      status: 'rejected',
      note: `Payment rejected: ${reason}`,
      ...(activeRem.txid ? { txid: activeRem.txid } : {}),
    });
    store.addAudit('admin', 'remediation_payment_rejected', order.id, `${activeRem.id}: ${reason}`);
    store.save();
    return res.json({ order: serializeOrderForClient(order) });
  });

  app.post('/api/admin/orders/:id/remediation/complete', adminLimiter, requireAdmin, async (req, res) => {
    const state = store.getState();
    const orderId = sanitizeSingleLineText(req.params.id, 40).toUpperCase();
    const order = state.orders.find((o) => o.id === orderId);
    const activeRem = order?.remediation;
    if (!order || !activeRem) {
      return res.status(404).json({ error: 'Remediation request not found.' });
    }
    if (activeRem.status !== 'in_progress') {
      return res.status(409).json({ error: 'Remediation payment must be confirmed before completion.' });
    }
    const summary = sanitizeMultiLineText(req.body?.completionSummary, 1000);
    if (summary.length < 15) {
      return res.status(400).json({
        error: 'Document specific remediation changes applied (minimum 15 characters). Do not mark complete without real change details.',
      });
    }
    const now = new Date().toISOString();
    activeRem.status = 'completed';
    activeRem.completedAt = now;
    activeRem.completionSummary = summary;
    activeRem.history.push({
      timestamp: now,
      actor: 'admin',
      status: 'completed',
      note: summary,
    });
    store.addAudit(
      'admin',
      'remediation_delivered',
      order.id,
      `Logged remediation delivery (${activeRem.id}); awaiting live verification re-test.`,
    );
    await queueAndSendNotification(
      order.email,
      order.id,
      'remediation_completed',
      'Remediation changes logged by engineer; run authorized re-test to verify fixes.',
    );
    store.save();
    return res.json({ order: serializeOrderForClient(order) });
  });

  // Admin updates receiving USDT TRC20 wallet
  app.put('/api/admin/settings/wallet', adminLimiter, requireAdmin, (req, res) => {
    const rawWallet = typeof req.body?.walletAddress === 'string' ? req.body.walletAddress.trim() : '';
    if (!validateTronAddress(rawWallet)) {
      return res.status(400).json({
        error: 'Enter a valid TRON TRC20 Base58Check address (34 characters starting with "T").',
      });
    }
    const state = store.getState();
    state.walletAddress = rawWallet;
    store.addAudit('admin', 'wallet_updated', null, `Updated USDT TRC20 wallet to ${rawWallet}.`);
    store.save();

    return res.json({ walletAddress: state.walletAddress });
  });

  // Scope Allowlist management (Admin only)
  app.get('/api/admin/allowlist', adminLimiter, requireAdmin, (_req, res) => {
    const state = store.getState();
    return res.json({ allowlist: state.allowlist });
  });

  app.post('/api/admin/allowlist', adminLimiter, requireAdmin, (req, res) => {
    const rawKind = req.body?.kind;
    if (
      rawKind !== 'domain' &&
      rawKind !== 'ipv4' &&
      rawKind !== 'ipv6' &&
      rawKind !== 'cidr'
    ) {
      return res.status(400).json({ error: 'Allowlist kind must be domain, ipv4, ipv6, or cidr.' });
    }
    const check = validateAllowlistPattern(rawKind, req.body?.value);
    if (!check.ok) {
      return res.status(400).json({ error: check.error });
    }

    let expiresAt: string | null = null;
    if (typeof req.body?.expiresAt === 'string' && req.body.expiresAt.trim()) {
      const parsedMs = Date.parse(req.body.expiresAt.trim());
      if (Number.isNaN(parsedMs) || parsedMs <= Date.now()) {
        return res.status(400).json({ error: 'Expiration timestamp must be a valid future ISO date.' });
      }
      expiresAt = new Date(parsedMs).toISOString();
    }

    const label = sanitizeSingleLineText(req.body?.label, 140) || `Authorized ${rawKind} rule`;
    const verifiedOwnership = req.body?.verifiedOwnership !== false;
    const testingAuthorized = req.body?.testingAuthorized !== false;
    const allowSafeActiveChecks = req.body?.allowSafeActiveChecks === true;
    const state = store.getState();

    const existing = state.allowlist.find(
      (e) => e.kind === rawKind && e.value.toLowerCase() === check.value.toLowerCase(),
    );
    let entry: ScopeAllowlistEntry;
    if (existing) {
      existing.label = label;
      existing.verifiedOwnership = verifiedOwnership;
      existing.testingAuthorized = testingAuthorized;
      existing.allowSafeActiveChecks = allowSafeActiveChecks;
      existing.active = true;
      existing.expiresAt = expiresAt;
      entry = existing;
    } else {
      entry = {
        id: `ALW-${crypto.randomBytes(4).toString('hex').toUpperCase()}`,
        kind: rawKind,
        value: check.value,
        label,
        verifiedOwnership,
        testingAuthorized,
        allowSafeActiveChecks,
        active: true,
        expiresAt,
        createdAt: new Date().toISOString(),
      };
      state.allowlist.unshift(entry);
    }

    store.addAudit(
      'admin',
      'allowlist_upserted',
      null,
      `Scope allowlist updated: ${entry.kind}=${entry.value} (activeChecks=${entry.allowSafeActiveChecks}).`,
    );
    store.save();
    return res.status(201).json({ entry, allowlist: state.allowlist });
  });

  app.patch('/api/admin/allowlist/:id', adminLimiter, requireAdmin, (req, res) => {
    const entryId = sanitizeSingleLineText(req.params.id, 60);
    const state = store.getState();
    const entry = state.allowlist.find((e) => e.id === entryId);
    if (!entry) {
      return res.status(404).json({ error: 'Scope allowlist entry not found.' });
    }
    if (typeof req.body?.active === 'boolean') entry.active = req.body.active;
    if (typeof req.body?.allowSafeActiveChecks === 'boolean') {
      entry.allowSafeActiveChecks = req.body.allowSafeActiveChecks;
    }
    if (typeof req.body?.testingAuthorized === 'boolean') {
      entry.testingAuthorized = req.body.testingAuthorized;
    }
    if (typeof req.body?.verifiedOwnership === 'boolean') {
      entry.verifiedOwnership = req.body.verifiedOwnership;
    }
    if (req.body?.expiresAt === null) {
      entry.expiresAt = null;
    } else if (typeof req.body?.expiresAt === 'string' && req.body.expiresAt.trim()) {
      const parsedMs = Date.parse(req.body.expiresAt.trim());
      if (Number.isNaN(parsedMs)) {
        return res.status(400).json({ error: 'Invalid expiration timestamp.' });
      }
      entry.expiresAt = new Date(parsedMs).toISOString();
    }

    store.addAudit(
      'admin',
      'allowlist_updated',
      null,
      `Allowlist entry ${entry.id} (${entry.value}) active=${entry.active}, activeChecks=${entry.allowSafeActiveChecks}.`,
    );
    store.save();
    return res.json({ entry, allowlist: state.allowlist });
  });

  app.delete('/api/admin/allowlist/:id', adminLimiter, requireAdmin, (req, res) => {
    const entryId = sanitizeSingleLineText(req.params.id, 60);
    const state = store.getState();
    const idx = state.allowlist.findIndex((e) => e.id === entryId);
    if (idx === -1) {
      return res.status(404).json({ error: 'Scope allowlist entry not found.' });
    }
    const [removed] = state.allowlist.splice(idx, 1);
    store.addAudit(
      'admin',
      'allowlist_deleted',
      null,
      `Removed allowlist entry ${removed.id} (${removed.kind}=${removed.value}).`,
    );
    store.save();
    return res.json({ ok: true, allowlist: state.allowlist });
  });

  // Dedicated Local Security Test Laboratory (Admin only, isolated to 127.0.0.1 ephemeral ports)
  function parseLabTargetId(raw: unknown): LabAppId | null {
    return raw === 'lab_webapp' || raw === 'lab_api' ? raw : null;
  }

  function parseLabProfile(raw: unknown): LabPostureProfile | undefined {
    if (raw === 'vulnerable' || raw === 'partial' || raw === 'hardened') {
      return raw;
    }
    return undefined;
  }

  app.get('/api/admin/lab', adminLimiter, requireAdmin, (_req, res) => {
    return res.json({ targets: lab.listDescriptors() });
  });

  app.post('/api/admin/lab/start', adminLimiter, requireAdmin, async (req, res) => {
    const targetId = parseLabTargetId(req.body?.targetId);
    if (!targetId) {
      return res.status(400).json({ error: 'Specify a valid local lab targetId (lab_webapp or lab_api).' });
    }
    const profile = parseLabProfile(req.body?.profile);
    const target = await lab.startTarget(targetId, profile);
    store.addAudit(
      'admin',
      'lab_target_started',
      null,
      `Started Local Lab target ${target.id} on ${target.url} (profile=${target.profile}).`,
    );
    store.save();
    return res.json({ target, targets: lab.listDescriptors() });
  });

  app.post('/api/admin/lab/stop', adminLimiter, requireAdmin, async (req, res) => {
    const targetId = parseLabTargetId(req.body?.targetId);
    if (!targetId) {
      return res.status(400).json({ error: 'Specify a valid local lab targetId (lab_webapp or lab_api).' });
    }
    await lab.stopTarget(targetId);
    store.addAudit('admin', 'lab_target_stopped', null, `Stopped Local Lab target ${targetId}.`);
    store.save();
    return res.json({ ok: true, targets: lab.listDescriptors() });
  });

  app.post('/api/admin/lab/profile', adminLimiter, requireAdmin, (req, res) => {
    const targetId = parseLabTargetId(req.body?.targetId);
    const profile = parseLabProfile(req.body?.profile);
    if (!targetId || !profile) {
      return res.status(400).json({ error: 'Valid targetId and profile (vulnerable, partial, hardened) are required.' });
    }
    const target = lab.setTargetProfile(targetId, profile);
    store.addAudit(
      'admin',
      'lab_profile_changed',
      null,
      `Switched Local Lab target ${target.id} security posture to ${profile}.`,
    );
    store.save();
    return res.json({ target, targets: lab.listDescriptors() });
  });

  app.post('/api/admin/lab/scan', adminLimiter, scanActionLimiter, requireAdmin, async (req, res) => {
    const targetId = parseLabTargetId(req.body?.targetId);
    if (!targetId) {
      return res.status(400).json({ error: 'Specify a valid local lab targetId (lab_webapp or lab_api).' });
    }
    const mode: AssessmentMode =
      req.body?.mode === 'passive_zap_baseline' ? 'passive_zap_baseline' : 'safe_active_validation';

    const running = lab.getRunningInstance(targetId);
    const targetDescriptor = lab.getDescriptor(targetId);
    if (!running || !targetDescriptor.running || !targetDescriptor.url) {
      return res.status(409).json({ error: 'Start the local lab target before running a security scan.' });
    }

    const labContext = { labTargetId: targetId, labPort: running.port };
    const telemetry = await handlers.scan(targetDescriptor.url, { labContext });
    let activeValidation: ActiveValidationTelemetry | null = null;
    if (mode === 'safe_active_validation') {
      activeValidation = await handlers.activeValidate(targetDescriptor.url, telemetry, { labContext });
    }

    const report = buildEvidenceBasedReportFromTelemetry({
      telemetry,
      activeTelemetry: activeValidation,
      assessmentMode: mode,
      preparedBy: 'WhiteHat Agency Local Lab Engine',
      skipTransportSchemeCheck: true,
      skipDnsChecks: true,
    });

    store.addAudit(
      'admin',
      'lab_scan_completed',
      null,
      `Local Lab ${mode} scan of ${targetId} (${running.profile}) verified ${report.findings?.length ?? 0} findings.`,
    );
    store.save();

    return res.json({
      target: targetDescriptor,
      telemetry,
      activeValidation,
      report,
    });
  });

  app.post('/api/admin/lab/retest', adminLimiter, scanActionLimiter, requireAdmin, async (req, res) => {
    const targetId = parseLabTargetId(req.body?.targetId);
    const previousReport = req.body?.previousReport as SecurityReport | undefined;
    if (!targetId || !previousReport || !Array.isArray(previousReport.findings)) {
      return res.status(400).json({ error: 'Provide targetId and previousReport with findings to verify.' });
    }

    const running = lab.getRunningInstance(targetId);
    const targetDescriptor = lab.getDescriptor(targetId);
    if (!running || !targetDescriptor.running || !targetDescriptor.url) {
      return res.status(409).json({ error: 'Start the local lab target before running a verification re-test.' });
    }

    const mode: AssessmentMode =
      previousReport.assessmentMode === 'passive_zap_baseline' && req.body?.mode !== 'safe_active_validation'
        ? 'passive_zap_baseline'
        : 'safe_active_validation';

    const labContext = { labTargetId: targetId, labPort: running.port };
    const telemetry = await handlers.scan(targetDescriptor.url, { labContext });
    let activeValidation: ActiveValidationTelemetry | null = null;
    if (mode === 'safe_active_validation') {
      activeValidation = await handlers.activeValidate(targetDescriptor.url, telemetry, { labContext });
    }

    const verifiedRetest = verifyRetestFindingsIndividually(
      previousReport.findings,
      telemetry,
      '',
      activeValidation,
      { skipTransportSchemeCheck: true, skipDnsChecks: true },
    );

    store.addAudit(
      'admin',
      'lab_retest_completed',
      null,
      `Local Lab re-test of ${targetId} (${running.profile}): ${verifiedRetest.verificationOutcome}.`,
    );
    store.save();

    return res.json({
      target: targetDescriptor,
      telemetry,
      activeValidation,
      retest: {
        testedAt: new Date().toISOString(),
        ...verifiedRetest,
        telemetry,
      },
    });
  });

  // Admin downloads clean complete source project ZIP (strictly excludes secrets, customer data, runtime stores, logs, keys)
  app.get('/api/admin/export-project.zip', adminLimiter, zipExportLimiter, requireAdmin, async (_req, res) => {
    try {
      const rootDir = process.cwd();
      const buffer = await buildCleanProjectZipBuffer(rootDir, [
        path.resolve(resolvedStoreArg),
        store.getSqlitePath(),
      ]);
      res.setHeader('Content-Type', 'application/zip');
      res.setHeader('Content-Disposition', 'attachment; filename="WhiteHat-Agency-RedTime-Fixed.zip"');
      res.setHeader('X-Content-Type-Options', 'nosniff');
      return res.send(buffer);
    } catch (err) {
      return res.status(500).json({
        error: err instanceof Error ? err.message : 'Unable to generate project ZIP archive.',
      });
    }
  });

  // Return JSON 404 for unknown /api routes
  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  return app;
}

export async function buildCleanProjectZipBuffer(
  rootDir: string,
  extraExcludedPaths: string[] = [],
): Promise<Buffer> {
  const excludedResolved = new Set(extraExcludedPaths.map((p) => path.resolve(p)));
  const zip = new JSZip();
  const excludedDirs = new Set([
    'node_modules',
    'dist',
    'data',
    'public',
    'coverage',
    'logs',
    'tmp',
    'temp',
    'backups',
  ]);
  const excludedFiles = new Set(['.DS_Store', 'Thumbs.db']);

  const isExcludedFile = (name: string, fullPath: string): boolean => {
    const abs = path.resolve(fullPath);
    if (excludedResolved.has(abs)) return true;
    for (const excl of excludedResolved) {
      if (abs.startsWith(`${excl}-`)) return true; // matches .sqlite-wal, .sqlite-shm
    }
    if (excludedFiles.has(name)) return true;
    if (name.startsWith('.env') && name !== '.env.example') return true;
    const lower = name.toLowerCase();
    if (
      lower.endsWith('.key') ||
      lower.endsWith('.pem') ||
      lower.endsWith('.p12') ||
      lower.endsWith('.pfx') ||
      lower.endsWith('.db') ||
      lower.endsWith('.db-wal') ||
      lower.endsWith('.db-shm') ||
      lower.endsWith('.sqlite') ||
      lower.endsWith('.sqlite3') ||
      lower.endsWith('.sqlite-wal') ||
      lower.endsWith('.sqlite-shm') ||
      lower.endsWith('.log') ||
      lower.endsWith('.pid') ||
      lower.endsWith('.bak') ||
      lower.endsWith('.tmp') ||
      lower.endsWith('.zip') ||
      lower.endsWith('.tgz') ||
      lower.includes('secret') ||
      lower.includes('credential') ||
      lower.includes('customer') ||
      /^store.*\.json$/i.test(lower)
    ) {
      return true;
    }
    return false;
  };

  const walkAndAdd = (currentDir: string, zipFolder: JSZip) => {
    const entries = fs.readdirSync(currentDir, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const fullPath = path.join(currentDir, entry.name);
      if (entry.isDirectory()) {
        if (entry.name.startsWith('.') || excludedDirs.has(entry.name)) continue;
        const childFolder = zipFolder.folder(entry.name);
        if (childFolder) {
          walkAndAdd(fullPath, childFolder);
        }
      } else if (entry.isFile()) {
        if (isExcludedFile(entry.name, fullPath)) continue;
        const content = fs.readFileSync(fullPath);
        zipFolder.file(entry.name, content);
      }
    }
  };

  walkAndAdd(rootDir, zip);
  return zip.generateAsync({ type: 'nodebuffer', compression: 'DEFLATE' });
}
