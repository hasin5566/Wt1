import { execFile } from 'node:child_process';
import dns from 'node:dns';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import {
  isBlockedIp,
  isHostnameInScope,
  matchesAllowlistEntry,
  sanitizeSingleLineText,
  validateTargetUrl,
} from './security.ts';

export interface TlsInspectionResult {
  applicable: boolean;
  connected: boolean;
  authorized: boolean;
  authorizationError: string | null;
  protocol: string | null;
  cipher: string | null;
  issuer: string | null;
  subject: string | null;
  validFrom: string | null;
  validTo: string | null;
  daysRemaining: number | null;
}

export interface CookieIssue {
  name: string;
  missingHttpOnly: boolean;
  missingSecure: boolean;
  missingSameSite: boolean;
  sameSiteNoneWithoutSecure?: boolean;
}

export interface ZapIntegrationStatus {
  engine: 'builtin_zap_baseline_equivalent' | 'owasp_zap_cli';
  externalZapAvailable: boolean;
  externalZapAlertCount?: number;
  detail: string;
}

export interface PassiveAuditTelemetry {
  scannedAt: string;
  targetUrl: string;
  finalUrl: string;
  hostname: string;
  resolvedIp: string;
  httpRedirectsToHttps: boolean | null;
  statusCode: number;
  redirectChain: string[];
  securityHeaders: {
    strictTransportSecurity: string | null;
    contentSecurityPolicy: string | null;
    xContentTypeOptions: string | null;
    xFrameOptions: string | null;
    referrerPolicy: string | null;
    permissionsPolicy: string | null;
    crossOriginOpenerPolicy: string | null;
    crossOriginResourcePolicy?: string | null;
    cacheControl?: string | null;
  };
  serverExposureHeaders: {
    server: string | null;
    xPoweredBy: string | null;
  };
  corsHeaders: {
    accessControlAllowOrigin: string | null;
    accessControlAllowCredentials: string | null;
  };
  totalCookiesObserved?: number;
  cookieIssues: CookieIssue[];
  tls: TlsInspectionResult;
  dns: {
    hasSpf: boolean;
    hasDmarc: boolean;
    hasCaa: boolean;
    checkedDomain?: string;
  };
  wellKnown: {
    hasSecurityTxt: boolean;
    hasRobotsTxt: boolean;
    hasSitemapXml?: boolean;
  };
  passiveHtmlSignals: {
    inspectedHtml: boolean;
    insecureFormActions: number;
    mixedContentScriptsOrFrames: number;
    externalScriptsWithoutSri?: number;
    targetBlankWithoutNoopener?: number;
    formsWithoutCsrfHint?: number;
    inlineScriptsCount?: number;
    discoveredPaths?: string[];
    generatorMeta: string | null;
    pageTitle: string | null;
  };
  zapIntegration?: ZapIntegrationStatus;
}

export interface LabScopeContext {
  labTargetId: string;
  labPort: number;
}

export interface AllowlistCheckEntry {
  kind: 'domain' | 'ipv4' | 'ipv6' | 'cidr';
  value: string;
  verifiedOwnership: boolean;
  testingAuthorized: boolean;
  allowSafeActiveChecks: boolean;
  active: boolean;
  expiresAt: string | null;
}

interface ResolvedPublicAddress {
  address: string;
  family: 4 | 6;
}

export async function resolveAndVerifyPublicIp(
  hostname: string,
  lookupFn: (host: string) => Promise<dns.LookupAddress[]> = (host) =>
    dns.promises.lookup(host, { all: true }),
): Promise<ResolvedPublicAddress> {
  const directIpType = net.isIP(hostname);
  if (directIpType === 4 || directIpType === 6) {
    if (isBlockedIp(hostname)) {
      throw new Error(`Blocked non-public IP address: ${hostname}`);
    }
    return { address: hostname, family: directIpType };
  }

  const records = await lookupFn(hostname);
  if (!records || records.length === 0) {
    throw new Error(`DNS resolution returned no records for ${hostname}`);
  }

  for (const rec of records) {
    if (isBlockedIp(rec.address)) {
      throw new Error(`DNS resolved to a restricted non-public address for ${hostname}`);
    }
  }

  // Prefer verified IPv4 over IPv6 on dual-stack hosts for IPv4-only container compatibility
  const preferred = records.find((r) => r.family === 4) || records[0];
  return {
    address: preferred.address,
    family: preferred.family === 6 ? 6 : 4,
  };
}

export function assertTargetAllowedByAllowlist(
  hostname: string,
  resolvedIp: string | null,
  entries: AllowlistCheckEntry[],
  requireActivePermission = false,
): { allowed: true; matched: AllowlistCheckEntry } | { allowed: false; reason: string } {
  const nowMs = Date.now();
  const activeEntries = entries.filter((entry) => {
    if (!entry.active) return false;
    if (entry.expiresAt) {
      const expMs = Date.parse(entry.expiresAt);
      if (Number.isNaN(expMs) || expMs <= nowMs) return false;
    }
    return true;
  });

  const matching = activeEntries.filter((entry) =>
    matchesAllowlistEntry(hostname, resolvedIp, { kind: entry.kind, value: entry.value }),
  );
  if (matching.length === 0) {
    return {
      allowed: false,
      reason: `Target ${hostname}${resolvedIp ? ` (${resolvedIp})` : ''} is not present on an active, unexpired Scope Allowlist entry.`,
    };
  }

  const authorized = matching.find(
    (m) =>
      m.verifiedOwnership &&
      m.testingAuthorized &&
      (!requireActivePermission || m.allowSafeActiveChecks),
  );
  if (!authorized) {
    return {
      allowed: false,
      reason: requireActivePermission
        ? `Allowlist entry for ${hostname} does not authorize safe active validation checks.`
        : `Allowlist entry for ${hostname} lacks both verified ownership and testing scope authorization.`,
    };
  }

  return { allowed: true, matched: authorized };
}

function validateUrlForScanner(
  rawUrl: string,
  labContext?: LabScopeContext,
): { ok: true; url: string; hostname: string } | { ok: false; error: string } {
  if (labContext) {
    let parsed: URL;
    try {
      parsed = new URL(rawUrl);
    } catch {
      return { ok: false, error: 'Invalid Local Lab target URL.' };
    }
    const portNum = parsed.port ? Number.parseInt(parsed.port, 10) : 80;
    if (
      parsed.protocol !== 'http:' ||
      parsed.hostname !== '127.0.0.1' ||
      portNum !== labContext.labPort
    ) {
      return {
        ok: false,
        error: `Lab scanner strictly restricted to local lab 127.0.0.1:${labContext.labPort}.`,
      };
    }
    parsed.hash = '';
    return { ok: true, url: parsed.toString(), hostname: '127.0.0.1' };
  }
  return validateTargetUrl(rawUrl);
}

interface RawFetchResult {
  statusCode: number;
  headers: Record<string, string | string[] | undefined>;
  body: string;
  finalUrl: string;
  redirectChain: string[];
  resolvedIp: string;
}

export async function fetchSinglePinned(
  parsedUrl: URL,
  pinned: ResolvedPublicAddress,
  timeoutMs: number,
  maxBytes: number,
  method: 'GET' | 'HEAD' | 'OPTIONS' | 'TRACE' = 'GET',
  extraHeaders: Record<string, string> = {},
): Promise<{ statusCode: number; headers: Record<string, string | string[] | undefined>; body: string }> {
  const isHttps = parsedUrl.protocol === 'https:';
  const transport = isHttps ? https : http;

  return new Promise((resolve, reject) => {
    let settled = false;
    const finishResolve = (val: {
      statusCode: number;
      headers: Record<string, string | string[] | undefined>;
      body: string;
    }) => {
      if (settled) return;
      settled = true;
      resolve(val);
    };
    const finishReject = (err: unknown) => {
      if (settled) return;
      settled = true;
      reject(err instanceof Error ? err : new Error(String(err)));
    };

    const req = transport.request(
      {
        protocol: parsedUrl.protocol,
        hostname: parsedUrl.hostname,
        port: parsedUrl.port ? Number.parseInt(parsedUrl.port, 10) : isHttps ? 443 : 80,
        path: `${parsedUrl.pathname}${parsedUrl.search}`,
        method,
        timeout: timeoutMs,
        headers: {
          'User-Agent': 'WhiteHatAgency-AuthorizedAudit/1.0',
          Accept: 'text/html,text/plain,application/json;q=0.9,*/*;q=0.8',
          Host: parsedUrl.host,
          ...extraHeaders,
        },
        lookup: (_hostname, options, callback) => {
          const cb = callback as unknown as (
            err: NodeJS.ErrnoException | null,
            address: string | dns.LookupAddress[],
            family?: number,
          ) => void;
          if (typeof options === 'object' && options !== null && options.all) {
            cb(null, [{ address: pinned.address, family: pinned.family }]);
          } else {
            cb(null, pinned.address, pinned.family);
          }
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        let total = 0;
        let truncated = false;
        res.on('data', (chunk: Buffer) => {
          total += chunk.length;
          if (total <= maxBytes) {
            chunks.push(chunk);
          } else if (!truncated) {
            truncated = true;
            const remaining = maxBytes - (total - chunk.length);
            if (remaining > 0) chunks.push(chunk.subarray(0, remaining));
            res.destroy();
          }
        });
        res.on('error', (err) => finishReject(err));
        res.on('end', () => {
          finishResolve({
            statusCode: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
        res.on('close', () => {
          finishResolve({
            statusCode: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      },
    );

    req.on('timeout', () => {
      req.destroy(new Error(`Request timed out after ${timeoutMs}ms`));
    });
    req.on('error', (err) => finishReject(err));
    req.end();
  });
}

export async function safePublicFetch(
  rawUrl: string,
  options: {
    maxRedirects?: number;
    timeoutMs?: number;
    maxBytes?: number;
    allowedHostname?: string;
    method?: 'GET' | 'HEAD' | 'OPTIONS' | 'TRACE';
    extraHeaders?: Record<string, string>;
    allowlist?: AllowlistCheckEntry[];
    labContext?: LabScopeContext;
    resolveFn?: (hostname: string) => Promise<ResolvedPublicAddress>;
    fetchFn?: typeof fetchSinglePinned;
  } = {},
): Promise<RawFetchResult> {
  const maxRedirects = options.maxRedirects ?? 3;
  const timeoutMs = options.timeoutMs ?? 8000;
  const maxBytes = options.maxBytes ?? 256 * 1024;
  const method = options.method ?? 'GET';
  const labCtx = options.labContext;
  const resolveFn =
    options.resolveFn ??
    (labCtx
      ? async (h: string) => {
          if (h !== '127.0.0.1') {
            throw new Error(`Lab fetch restricted to 127.0.0.1, got ${h}`);
          }
          return { address: '127.0.0.1', family: 4 as const };
        }
      : (h: string) => resolveAndVerifyPublicIp(h));
  const fetchFn = options.fetchFn ?? fetchSinglePinned;

  const initialCheck = validateUrlForScanner(rawUrl, labCtx);
  if (!initialCheck.ok) {
    throw new Error(initialCheck.error);
  }
  const authorizedHostname = (options.allowedHostname || initialCheck.hostname).toLowerCase();

  let currentUrl = initialCheck.url;
  const redirectChain: string[] = [];

  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    const check = validateUrlForScanner(currentUrl, labCtx);
    if (!check.ok) {
      throw new Error(check.error);
    }
    if (!isHostnameInScope(check.hostname, authorizedHostname)) {
      throw new Error(
        `Redirect target hostname (${check.hostname}) is outside the authorized scanning scope (${authorizedHostname}).`,
      );
    }

    const parsed = new URL(check.url);
    const pinned = await resolveFn(check.hostname);
    if (!labCtx && options.allowlist && options.allowlist.length > 0) {
      const alCheck = assertTargetAllowedByAllowlist(check.hostname, pinned.address, options.allowlist);
      if (!alCheck.allowed) {
        throw new Error(alCheck.reason);
      }
    }

    const response = await fetchFn(parsed, pinned, timeoutMs, maxBytes, method, options.extraHeaders);

    if (!response.statusCode || response.statusCode < 100 || response.statusCode >= 600) {
      throw new Error(`Target returned invalid HTTP status (${response.statusCode}).`);
    }

    const locationHeader = response.headers.location;
    const location = Array.isArray(locationHeader) ? locationHeader[0] : locationHeader;
    if (
      [301, 302, 303, 307, 308].includes(response.statusCode) &&
      typeof location === 'string' &&
      location.trim() &&
      hop < maxRedirects
    ) {
      redirectChain.push(check.url);
      const nextUrl = new URL(location.trim(), check.url).toString();
      const nextCheck = validateUrlForScanner(nextUrl, labCtx);
      if (!nextCheck.ok) {
        throw new Error(nextCheck.error);
      }
      if (!isHostnameInScope(nextCheck.hostname, authorizedHostname)) {
        throw new Error(
          `Redirect target hostname (${nextCheck.hostname}) is outside the authorized scanning scope (${authorizedHostname}).`,
        );
      }
      currentUrl = nextCheck.url;
      continue;
    }

    return {
      statusCode: response.statusCode,
      headers: response.headers,
      body: response.body,
      finalUrl: check.url,
      redirectChain,
      resolvedIp: pinned.address,
    };
  }

  throw new Error('Exceeded maximum redirect hops');
}

function headerFirst(
  headers: Record<string, string | string[] | undefined>,
  name: string,
): string | null {
  const val = headers[name.toLowerCase()];
  if (typeof val === 'string') return sanitizeSingleLineText(val, 400);
  if (Array.isArray(val) && val.length > 0) return sanitizeSingleLineText(val.join('; '), 400);
  return null;
}

async function inspectTls(hostname: string, port: number, pinned: ResolvedPublicAddress): Promise<TlsInspectionResult> {
  return new Promise((resolve) => {
    let settled = false;
    const done = (res: TlsInspectionResult) => {
      if (settled) return;
      settled = true;
      resolve(res);
    };

    const socket = tls.connect(
      {
        host: pinned.address,
        port,
        servername: net.isIP(hostname) ? undefined : hostname,
        rejectUnauthorized: false,
        timeout: 6000,
      },
      () => {
        const cert = socket.getPeerCertificate();
        const cipher = socket.getCipher();
        const protocol = socket.getProtocol();
        let daysRemaining: number | null = null;
        if (cert && cert.valid_to) {
          const expMs = Date.parse(cert.valid_to);
          if (!Number.isNaN(expMs)) {
            daysRemaining = Math.floor((expMs - Date.now()) / (1000 * 60 * 60 * 24));
          }
        }
        const rawIssuer = cert?.issuer?.O ?? cert?.issuer?.CN ?? null;
        const rawSubject = cert?.subject?.CN ?? null;
        const result: TlsInspectionResult = {
          applicable: true,
          connected: true,
          authorized: socket.authorized,
          authorizationError: socket.authorizationError ? String(socket.authorizationError) : null,
          protocol: protocol || null,
          cipher: cipher?.name || null,
          issuer: Array.isArray(rawIssuer) ? rawIssuer.join(', ') : rawIssuer,
          subject: Array.isArray(rawSubject) ? rawSubject.join(', ') : rawSubject,
          validFrom: cert?.valid_from || null,
          validTo: cert?.valid_to || null,
          daysRemaining,
        };
        socket.end();
        socket.destroy();
        done(result);
      },
    );

    socket.on('timeout', () => {
      socket.destroy();
      done({
        applicable: true,
        connected: false,
        authorized: false,
        authorizationError: 'TLS handshake timed out',
        protocol: null,
        cipher: null,
        issuer: null,
        subject: null,
        validFrom: null,
        validTo: null,
        daysRemaining: null,
      });
    });

    socket.on('error', (err) => {
      socket.destroy();
      done({
        applicable: true,
        connected: false,
        authorized: false,
        authorizationError: sanitizeSingleLineText(err.message, 150),
        protocol: null,
        cipher: null,
        issuer: null,
        subject: null,
        validFrom: null,
        validTo: null,
        daysRemaining: null,
      });
    });
  });
}

export function parseSetCookies(rawCookies: string | string[] | undefined): {
  totalCookies: number;
  issues: CookieIssue[];
} {
  if (!rawCookies) return { totalCookies: 0, issues: [] };
  const list = (Array.isArray(rawCookies) ? rawCookies : [rawCookies]).filter((c) => c.trim().length > 0);
  const parsed = list.slice(0, 12).map((cookieStr) => {
    const parts = cookieStr.split(';').map((p) => p.trim());
    const namePart = parts[0] || '';
    const eqIdx = namePart.indexOf('=');
    const name = sanitizeSingleLineText(eqIdx > 0 ? namePart.slice(0, eqIdx) : namePart, 60) || 'cookie';
    const lowerAttrs = new Set(parts.slice(1).map((p) => p.toLowerCase()));
    const sameSiteAttr = parts.slice(1).find((p) => p.toLowerCase().startsWith('samesite='));
    const hasSameSite = Boolean(sameSiteAttr);
    const sameSiteNone = sameSiteAttr ? sameSiteAttr.toLowerCase() === 'samesite=none' : false;
    const missingSecure = !lowerAttrs.has('secure');
    return {
      name,
      missingHttpOnly: !lowerAttrs.has('httponly'),
      missingSecure,
      missingSameSite: !hasSameSite,
      ...(sameSiteNone && missingSecure ? { sameSiteNoneWithoutSecure: true } : {}),
    };
  });
  return {
    totalCookies: list.length,
    issues: parsed.filter(
      (c) => c.missingHttpOnly || c.missingSecure || c.missingSameSite || c.sameSiteNoneWithoutSecure,
    ),
  };
}

export function getDnsDomainCandidates(hostname: string): string[] {
  const clean = hostname.trim().toLowerCase().replace(/\.$/, '');
  if (!clean || net.isIP(clean)) return [];
  const labels = clean.split('.').filter(Boolean);
  const candidates: string[] = [];
  for (let i = 0; i <= Math.max(0, labels.length - 2); i += 1) {
    const sub = labels.slice(i).join('.');
    if (!candidates.includes(sub)) candidates.push(sub);
  }
  return candidates;
}

export function extractHtmlPassiveSignals(
  body: string,
  protocol: string,
  baseHostname = '',
): {
  insecureFormActions: number;
  mixedContentScriptsOrFrames: number;
  externalScriptsWithoutSri: number;
  targetBlankWithoutNoopener: number;
  formsWithoutCsrfHint: number;
  inlineScriptsCount: number;
  discoveredPaths: string[];
  generatorMeta: string | null;
  pageTitle: string | null;
} {
  if (!body) {
    return {
      insecureFormActions: 0,
      mixedContentScriptsOrFrames: 0,
      externalScriptsWithoutSri: 0,
      targetBlankWithoutNoopener: 0,
      formsWithoutCsrfHint: 0,
      inlineScriptsCount: 0,
      discoveredPaths: [],
      generatorMeta: null,
      pageTitle: null,
    };
  }

  const formMatches = body.match(/<form\b[^>]*\baction\s*=\s*(?:["']http:\/\/[^"']+["']|http:\/\/[^\s>]+)/gi);
  const insecureFormActions = formMatches ? formMatches.length : 0;

  let mixedContentScriptsOrFrames = 0;
  if (protocol === 'https:') {
    const mixedMatches = body.match(
      /<(?:script|iframe)\b[^>]*\bsrc\s*=\s*(?:["']http:\/\/[^"']+["']|http:\/\/[^\s>]+)/gi,
    );
    mixedContentScriptsOrFrames = mixedMatches ? mixedMatches.length : 0;
  }

  let externalScriptsWithoutSri = 0;
  let inlineScriptsCount = 0;
  const scriptTagRegex = /<script\b([^>]*)>/gi;
  let scriptMatch: RegExpExecArray | null;
  while ((scriptMatch = scriptTagRegex.exec(body)) !== null) {
    const attrs = scriptMatch[1] || '';
    const srcMatch = /\bsrc\s*=\s*["']([^"']+)["']/i.exec(attrs);
    if (!srcMatch) {
      inlineScriptsCount += 1;
      continue;
    }
    const src = srcMatch[1].trim();
    if (/^https?:\/\//i.test(src)) {
      try {
        const scriptHost = new URL(src).hostname.toLowerCase();
        if (baseHostname && !isHostnameInScope(scriptHost, baseHostname) && !/\bintegrity\s*=/i.test(attrs)) {
          externalScriptsWithoutSri += 1;
        }
      } catch {
        // Ignore unparseable URL
      }
    }
  }

  let targetBlankWithoutNoopener = 0;
  const anchorTagRegex = /<a\b([^>]*)>/gi;
  let anchorMatch: RegExpExecArray | null;
  const discoveredSet = new Set<string>();
  while ((anchorMatch = anchorTagRegex.exec(body)) !== null) {
    const attrs = anchorMatch[1] || '';
    if (/\btarget\s*=\s*["']?_blank["']?/i.test(attrs)) {
      const relMatch = /\brel\s*=\s*["']([^"']*)["']/i.exec(attrs);
      const relVal = (relMatch?.[1] || '').toLowerCase();
      if (!relVal.includes('noopener') && !relVal.includes('noreferrer')) {
        targetBlankWithoutNoopener += 1;
      }
    }
    const hrefMatch = /\bhref\s*=\s*["']([^"']+)["']/i.exec(attrs);
    if (hrefMatch && hrefMatch[1]) {
      const href = hrefMatch[1].trim();
      if (href.startsWith('/') && !href.startsWith('//') && href.length <= 120 && discoveredSet.size < 12) {
        discoveredSet.add(href.split('#')[0]);
      }
    }
  }

  let formsWithoutCsrfHint = 0;
  const formBlockRegex = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
  let formBlock: RegExpExecArray | null;
  while ((formBlock = formBlockRegex.exec(body)) !== null) {
    const attrs = formBlock[1] || '';
    const inner = formBlock[2] || '';
    if (/\bmethod\s*=\s*["']?post["']?/i.test(attrs)) {
      if (!/(csrf|xsrf|_token|authenticity_token)/i.test(inner)) {
        formsWithoutCsrfHint += 1;
      }
    }
  }

  let generatorMeta: string | null = null;
  const metaTagRegex = /<meta\b[^>]*>/gi;
  let metaMatch: RegExpExecArray | null;
  while ((metaMatch = metaTagRegex.exec(body)) !== null) {
    const tag = metaMatch[0];
    if (/\bname\s*=\s*["']?generator["']?/i.test(tag)) {
      const contentMatch = /\bcontent\s*=\s*["']([^"']+)["']/i.exec(tag);
      if (contentMatch && contentMatch[1]) {
        generatorMeta = sanitizeSingleLineText(contentMatch[1], 100);
        break;
      }
    }
  }

  let pageTitle: string | null = null;
  const titleMatch = /<title[^>]*>([^<]{1,120})<\/title>/i.exec(body);
  if (titleMatch && titleMatch[1]) {
    pageTitle = sanitizeSingleLineText(titleMatch[1], 100);
  }

  return {
    insecureFormActions,
    mixedContentScriptsOrFrames,
    externalScriptsWithoutSri,
    targetBlankWithoutNoopener,
    formsWithoutCsrfHint,
    inlineScriptsCount,
    discoveredPaths: Array.from(discoveredSet),
    generatorMeta,
    pageTitle,
  };
}

export async function inspectHttpToHttpsRedirect(
  initialParsed: URL,
  authorizedHostname: string,
  pinnedInitial: ResolvedPublicAddress,
  fetchFn: typeof fetchSinglePinned = fetchSinglePinned,
): Promise<boolean | null> {
  try {
    const httpProbeUrl = `http://${initialParsed.hostname}${initialParsed.pathname}`;
    const httpCheck = validateTargetUrl(httpProbeUrl);
    if (!httpCheck.ok) return null;

    const httpRaw = await fetchFn(new URL(httpCheck.url), pinnedInitial, 5000, 4096);
    const loc = headerFirst(httpRaw.headers, 'location');
    if (![301, 302, 307, 308].includes(httpRaw.statusCode) || !loc) {
      return false;
    }

    const nextUrl = new URL(loc, httpCheck.url);
    const nextCheck = validateTargetUrl(nextUrl.toString());
    if (!nextCheck.ok) return false;

    return nextUrl.protocol === 'https:' && isHostnameInScope(nextCheck.hostname, authorizedHostname);
  } catch {
    return null;
  }
}

export async function verifyDomainOwnership(
  targetUrl: string,
  hostname: string,
  verifyToken: string,
): Promise<{ verified: boolean; method: 'dns_txt' | 'well_known' | 'none'; detail: string }> {
  // 1. Check DNS TXT records
  try {
    const txtRecords = await dns.promises.resolveTxt(hostname);
    const flat = txtRecords.map((chunks) => chunks.join(''));
    if (flat.some((val) => val.includes(verifyToken))) {
      return {
        verified: true,
        method: 'dns_txt',
        detail: `Verified DNS TXT ownership token on ${hostname}.`,
      };
    }
  } catch {
    // Fall through to .well-known check
  }

  // 2. Check /.well-known/whitehat-agency.txt
  try {
    const parsed = new URL(targetUrl);
    const wellKnownUrl = `${parsed.protocol}//${parsed.host}/.well-known/whitehat-agency.txt`;
    const res = await safePublicFetch(wellKnownUrl, {
      maxRedirects: 1,
      timeoutMs: 5000,
      maxBytes: 8192,
      allowedHostname: hostname,
    });
    if (res.statusCode >= 200 && res.statusCode < 300 && res.body.includes(verifyToken)) {
      return {
        verified: true,
        method: 'well_known',
        detail: `Verified ownership token at ${wellKnownUrl}.`,
      };
    }
  } catch {
    // Not reachable or token absent
  }

  return {
    verified: false,
    method: 'none',
    detail: `Ownership token (${verifyToken}) was not found in DNS TXT or /.well-known/whitehat-agency.txt.`,
  };
}

export async function runExternalZapBaselineIfEnabled(
  targetUrl: string,
): Promise<ZapIntegrationStatus> {
  if (process.env.ENABLE_EXTERNAL_ZAP?.trim().toLowerCase() !== 'true') {
    return {
      engine: 'builtin_zap_baseline_equivalent',
      externalZapAvailable: false,
      detail:
        'Using built-in OWASP ZAP Baseline-equivalent passive analyzer (set ENABLE_EXTERNAL_ZAP=true with zap-baseline.py installed to attach external ZAP alerts).',
    };
  }

  const zapCmd = process.env.ZAP_BASELINE_CMD?.trim() || 'zap-baseline.py';
  if (!/^[a-zA-Z0-9._/-]+$/.test(zapCmd)) {
    return {
      engine: 'builtin_zap_baseline_equivalent',
      externalZapAvailable: false,
      detail: 'Configured ZAP_BASELINE_CMD path contains invalid characters; using built-in passive analyzer.',
    };
  }

  const tmpReport = path.join(os.tmpdir(), `zap-baseline-${Date.now()}.json`);
  try {
    await new Promise<void>((resolve, reject) => {
      execFile(
        zapCmd,
        ['-t', targetUrl, '-J', tmpReport, '-m', '1'],
        { timeout: 60_000 },
        (err) => {
          // zap-baseline.py exits 2 on WARN findings while still writing JSON report
          if (fs.existsSync(tmpReport)) return resolve();
          return reject(err || new Error('OWASP ZAP baseline CLI unavailable'));
        },
      );
    });
    const parsed = JSON.parse(fs.readFileSync(tmpReport, 'utf8')) as {
      site?: Array<{ alerts?: unknown[] }>;
    };
    const alertCount = Array.isArray(parsed.site?.[0]?.alerts) ? parsed.site[0].alerts.length : 0;
    return {
      engine: 'owasp_zap_cli',
      externalZapAvailable: true,
      externalZapAlertCount: alertCount,
      detail: `External OWASP ZAP Baseline scan completed cleanly (${alertCount} alert group(s) returned).`,
    };
  } catch {
    return {
      engine: 'builtin_zap_baseline_equivalent',
      externalZapAvailable: false,
      detail:
        'External zap-baseline.py binary not installed in runtime environment; running built-in ZAP-equivalent passive rules.',
    };
  } finally {
    fs.rmSync(tmpReport, { force: true });
  }
}

export async function runPassiveSecurityScan(
  targetUrl: string,
  options: {
    allowlist?: AllowlistCheckEntry[];
    labContext?: LabScopeContext;
  } = {},
): Promise<PassiveAuditTelemetry> {
  const labCtx = options.labContext;
  const urlCheck = validateUrlForScanner(targetUrl, labCtx);
  if (!urlCheck.ok) {
    throw new Error(urlCheck.error);
  }

  const initialParsed = new URL(urlCheck.url);
  const pinnedInitial: ResolvedPublicAddress = labCtx
    ? { address: '127.0.0.1', family: 4 }
    : await resolveAndVerifyPublicIp(urlCheck.hostname);

  if (!labCtx && options.allowlist) {
    const alCheck = assertTargetAllowedByAllowlist(
      urlCheck.hostname,
      pinnedInitial.address,
      options.allowlist,
    );
    if (!alCheck.allowed) {
      throw new Error(alCheck.reason);
    }
  }

  // 1. Fetch primary URL safely within authorized hostname scope
  const mainRes = await safePublicFetch(urlCheck.url, {
    allowedHostname: urlCheck.hostname,
    allowlist: options.allowlist,
    labContext: labCtx,
    resolveFn: async () => pinnedInitial,
  });
  const finalParsed = new URL(mainRes.finalUrl);
  const finalPinned: ResolvedPublicAddress = labCtx
    ? pinnedInitial
    : finalParsed.hostname === urlCheck.hostname
      ? pinnedInitial
      : await resolveAndVerifyPublicIp(finalParsed.hostname);

  // 2. Check HTTP -> HTTPS redirect posture (scope-checked; skip for local lab HTTP-only servers)
  const httpRedirectsToHttps = labCtx
    ? false
    : await inspectHttpToHttpsRedirect(initialParsed, urlCheck.hostname, pinnedInitial);

  // 3. TLS certificate & protocol inspection
  const tlsResult: TlsInspectionResult =
    finalParsed.protocol === 'https:'
      ? await inspectTls(
          finalParsed.hostname,
          finalParsed.port ? Number.parseInt(finalParsed.port, 10) : 443,
          finalPinned,
        )
      : {
          applicable: false,
          connected: false,
          authorized: false,
          authorizationError: 'Target is using unencrypted HTTP instead of HTTPS',
          protocol: null,
          cipher: null,
          issuer: null,
          subject: null,
          validFrom: null,
          validTo: null,
          daysRemaining: null,
        };

  // 4. DNS SPF / DMARC / CAA checks (skipped cleanly for localhost lab)
  let checkedDomain = finalParsed.hostname;
  let hasSpf = false;
  let hasDmarc = false;
  let hasCaa = false;

  if (!labCtx) {
    const dnsCandidates = getDnsDomainCandidates(finalParsed.hostname);
    checkedDomain = dnsCandidates[0] || finalParsed.hostname;

    for (const domainCandidate of dnsCandidates) {
      try {
        const txt = await dns.promises.resolveTxt(domainCandidate);
        if (txt.some((parts) => parts.join('').toLowerCase().includes('v=spf1'))) {
          hasSpf = true;
          checkedDomain = domainCandidate;
          break;
        }
      } catch {
        // Try parent organizational domain
      }
    }

    for (const domainCandidate of dnsCandidates) {
      try {
        const dmarcTxt = await dns.promises.resolveTxt(`_dmarc.${domainCandidate}`);
        if (dmarcTxt.some((parts) => parts.join('').toLowerCase().includes('v=dmarc1'))) {
          hasDmarc = true;
          break;
        }
      } catch {
        // Try parent organizational domain
      }
    }

    for (const domainCandidate of dnsCandidates) {
      try {
        const caa = await dns.promises.resolveCaa(domainCandidate);
        if (Array.isArray(caa) && caa.length > 0) {
          hasCaa = true;
          break;
        }
      } catch {
        // Try parent organizational domain
      }
    }
  }

  // 5. Passive /.well-known/security.txt, /robots.txt, and /sitemap.xml checks
  let hasSecurityTxt = false;
  let hasRobotsTxt = false;
  let hasSitemapXml = false;
  try {
    const secRes = await safePublicFetch(`${finalParsed.protocol}//${finalParsed.host}/.well-known/security.txt`, {
      maxRedirects: 1,
      timeoutMs: 4000,
      maxBytes: 8192,
      allowedHostname: urlCheck.hostname,
      allowlist: options.allowlist,
      labContext: labCtx,
    });
    hasSecurityTxt = secRes.statusCode >= 200 && secRes.statusCode < 300 && /contact:/i.test(secRes.body);
  } catch {
    hasSecurityTxt = false;
  }
  try {
    const robRes = await safePublicFetch(`${finalParsed.protocol}//${finalParsed.host}/robots.txt`, {
      maxRedirects: 1,
      timeoutMs: 4000,
      maxBytes: 8192,
      allowedHostname: urlCheck.hostname,
      allowlist: options.allowlist,
      labContext: labCtx,
    });
    hasRobotsTxt = robRes.statusCode >= 200 && robRes.statusCode < 300 && robRes.body.length > 0;
  } catch {
    hasRobotsTxt = false;
  }
  try {
    const smRes = await safePublicFetch(`${finalParsed.protocol}//${finalParsed.host}/sitemap.xml`, {
      maxRedirects: 1,
      timeoutMs: 4000,
      maxBytes: 8192,
      allowedHostname: urlCheck.hostname,
      allowlist: options.allowlist,
      labContext: labCtx,
    });
    hasSitemapXml = smRes.statusCode >= 200 && smRes.statusCode < 300 && /<urlset|<sitemapindex/i.test(smRes.body);
  } catch {
    hasSitemapXml = false;
  }

  // 6. Passive HTML signal inspection (read-only string matching on capped body)
  const contentType = headerFirst(mainRes.headers, 'content-type') || '';
  const inspectedHtml = contentType.toLowerCase().includes('text/html');
  const htmlSignals = inspectedHtml
    ? extractHtmlPassiveSignals(mainRes.body, finalParsed.protocol, finalParsed.hostname)
    : {
        insecureFormActions: 0,
        mixedContentScriptsOrFrames: 0,
        externalScriptsWithoutSri: 0,
        targetBlankWithoutNoopener: 0,
        formsWithoutCsrfHint: 0,
        inlineScriptsCount: 0,
        discoveredPaths: [],
        generatorMeta: null,
        pageTitle: null,
      };

  const cookieAudit = parseSetCookies(mainRes.headers['set-cookie']);
  const zapIntegration = labCtx
    ? {
        engine: 'builtin_zap_baseline_equivalent' as const,
        externalZapAvailable: false,
        detail: 'Built-in OWASP ZAP Baseline-equivalent passive analyzer executed against isolated Local Lab target.',
      }
    : await runExternalZapBaselineIfEnabled(mainRes.finalUrl);

  return {
    scannedAt: new Date().toISOString(),
    targetUrl: urlCheck.url,
    finalUrl: mainRes.finalUrl,
    hostname: finalParsed.hostname,
    resolvedIp: mainRes.resolvedIp,
    httpRedirectsToHttps,
    statusCode: mainRes.statusCode,
    redirectChain: mainRes.redirectChain,
    securityHeaders: {
      strictTransportSecurity: headerFirst(mainRes.headers, 'strict-transport-security'),
      contentSecurityPolicy: headerFirst(mainRes.headers, 'content-security-policy'),
      xContentTypeOptions: headerFirst(mainRes.headers, 'x-content-type-options'),
      xFrameOptions: headerFirst(mainRes.headers, 'x-frame-options'),
      referrerPolicy: headerFirst(mainRes.headers, 'referrer-policy'),
      permissionsPolicy: headerFirst(mainRes.headers, 'permissions-policy'),
      crossOriginOpenerPolicy: headerFirst(mainRes.headers, 'cross-origin-opener-policy'),
      crossOriginResourcePolicy: headerFirst(mainRes.headers, 'cross-origin-resource-policy'),
      cacheControl: headerFirst(mainRes.headers, 'cache-control'),
    },
    serverExposureHeaders: {
      server: headerFirst(mainRes.headers, 'server'),
      xPoweredBy: headerFirst(mainRes.headers, 'x-powered-by'),
    },
    corsHeaders: {
      accessControlAllowOrigin: headerFirst(mainRes.headers, 'access-control-allow-origin'),
      accessControlAllowCredentials: headerFirst(mainRes.headers, 'access-control-allow-credentials'),
    },
    totalCookiesObserved: cookieAudit.totalCookies,
    cookieIssues: cookieAudit.issues,
    tls: tlsResult,
    dns: {
      hasSpf,
      hasDmarc,
      hasCaa,
      checkedDomain,
    },
    wellKnown: {
      hasSecurityTxt,
      hasRobotsTxt,
      hasSitemapXml,
    },
    passiveHtmlSignals: {
      inspectedHtml,
      ...htmlSignals,
    },
    zapIntegration,
  };
}

export function didSecurityPostureChange(
  previous: PassiveAuditTelemetry | null,
  current: PassiveAuditTelemetry,
): boolean {
  if (!previous) return true;
  const pickPosture = (t: PassiveAuditTelemetry) => ({
    httpRedirectsToHttps: t.httpRedirectsToHttps,
    securityHeaders: t.securityHeaders,
    serverExposureHeaders: t.serverExposureHeaders,
    corsHeaders: t.corsHeaders,
    cookieIssues: t.cookieIssues,
    tls: {
      applicable: t.tls.applicable,
      connected: t.tls.connected,
      authorized: t.tls.authorized,
      protocol: t.tls.protocol,
      cipher: t.tls.cipher,
    },
    dns: {
      hasSpf: t.dns.hasSpf,
      hasDmarc: t.dns.hasDmarc,
      hasCaa: t.dns.hasCaa,
    },
    wellKnown: {
      hasSecurityTxt: t.wellKnown.hasSecurityTxt,
    },
    passiveHtmlSignals: {
      insecureFormActions: t.passiveHtmlSignals.insecureFormActions,
      mixedContentScriptsOrFrames: t.passiveHtmlSignals.mixedContentScriptsOrFrames,
      externalScriptsWithoutSri: t.passiveHtmlSignals.externalScriptsWithoutSri ?? 0,
      targetBlankWithoutNoopener: t.passiveHtmlSignals.targetBlankWithoutNoopener ?? 0,
      formsWithoutCsrfHint: t.passiveHtmlSignals.formsWithoutCsrfHint ?? 0,
      generatorMeta: t.passiveHtmlSignals.generatorMeta,
    },
  });
  return JSON.stringify(pickPosture(previous)) !== JSON.stringify(pickPosture(current));
}
