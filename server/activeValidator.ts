import {
  assertTargetAllowedByAllowlist,
  safePublicFetch,
  type AllowlistCheckEntry,
  type LabScopeContext,
  type PassiveAuditTelemetry,
} from './scanner.ts';
import { sanitizeSingleLineText } from './security.ts';

export interface ActiveEndpointProbe {
  path: string;
  method: string;
  statusCode: number;
  detail: string;
  matched: boolean;
}

export interface ActiveValidationTelemetry {
  validatedAt: string;
  targetUrl: string;
  totalRequestsMade: number;
  httpMethods: {
    optionsAllowed: string | null;
    traceEnabled: boolean;
    traceStatus: number | null;
  };
  corsReflection: {
    reflectedArbitraryOrigin: boolean;
    reflectedNullOrigin: boolean;
    withCredentials: boolean;
    observedAllowOrigin: string | null;
  };
  exposedPaths: ActiveEndpointProbe[];
  unauthenticatedApiEndpoints: ActiveEndpointProbe[];
  verboseErrorLeakage: {
    detected: boolean;
    path: string | null;
    statusCode: number | null;
    signature: string | null;
  };
  inputReflectionSurface: {
    detected: boolean;
    path: string | null;
    markerReflected: boolean;
    lacksStrictCsp: boolean;
  };
  authRateLimitPosture: {
    loginPathChecked: string | null;
    statusCode: number | null;
    rateLimitHeaderPresent: boolean;
    cacheControlNoStore: boolean;
  };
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

function isLikelyHtmlSoft404(headers: Record<string, string | string[] | undefined>, body: string): boolean {
  const ct = (headerFirst(headers, 'content-type') || '').toLowerCase();
  if (ct.includes('text/html')) return true;
  return /^\s*(?:<!doctype\s+html|<html\b)/i.test(body);
}

export async function runSafeActiveValidation(
  targetUrl: string,
  passiveTelemetry: PassiveAuditTelemetry,
  options: {
    allowlist?: AllowlistCheckEntry[];
    labContext?: LabScopeContext;
  } = {},
): Promise<ActiveValidationTelemetry> {
  const labCtx = options.labContext;
  if (!labCtx && options.allowlist) {
    const alCheck = assertTargetAllowedByAllowlist(
      passiveTelemetry.hostname,
      passiveTelemetry.resolvedIp,
      options.allowlist,
      true,
    );
    if (!alCheck.allowed) {
      throw new Error(alCheck.reason);
    }
  }

  const base = new URL(passiveTelemetry.finalUrl || targetUrl);
  const origin = `${base.protocol}//${base.host}`;
  let requestsMade = 0;

  const fetchSafe = async (
    url: string,
    method: 'GET' | 'HEAD' | 'OPTIONS' | 'TRACE' = 'GET',
    extraHeaders: Record<string, string> = {},
  ) => {
    requestsMade += 1;
    return safePublicFetch(url, {
      maxRedirects: 2,
      timeoutMs: 5000,
      maxBytes: 65_536,
      allowedHostname: passiveTelemetry.hostname,
      method,
      extraHeaders,
      allowlist: options.allowlist,
      labContext: labCtx,
    });
  };

  // 1. Safe HTTP Method Posture (OPTIONS + single TRACE probe)
  let optionsAllowed: string | null = null;
  let traceEnabled = false;
  let traceStatus: number | null = null;
  try {
    const optRes = await fetchSafe(origin + base.pathname, 'OPTIONS');
    optionsAllowed = headerFirst(optRes.headers, 'allow') || headerFirst(optRes.headers, 'access-control-allow-methods');
  } catch {
    optionsAllowed = null;
  }

  try {
    const traceRes = await fetchSafe(origin + base.pathname, 'TRACE', {
      'X-WhiteHat-Trace-Probe': 'SafeTraceCheck',
    });
    traceStatus = traceRes.statusCode;
    traceEnabled =
      traceRes.statusCode === 200 &&
      (traceRes.body.includes('X-WhiteHat-Trace-Probe') ||
        traceRes.body.toUpperCase().includes('TRACE '));
  } catch {
    traceEnabled = false;
  }

  // 2. Safe CORS Origin Reflection Verification
  let reflectedArbitraryOrigin = false;
  let reflectedNullOrigin = false;
  let withCredentials = false;
  let observedAllowOrigin: string | null = null;

  try {
    const probeOrigin = 'https://untrusted-scope-probe.invalid';
    const corsRes = await fetchSafe(origin + base.pathname, 'GET', { Origin: probeOrigin });
    const acao = headerFirst(corsRes.headers, 'access-control-allow-origin');
    const acac = headerFirst(corsRes.headers, 'access-control-allow-credentials');
    if (acao && acao.toLowerCase() === probeOrigin) {
      reflectedArbitraryOrigin = true;
      observedAllowOrigin = acao;
    }
    if (acac && acac.toLowerCase() === 'true') {
      withCredentials = true;
    }
  } catch {
    // Ignore CORS probe failure
  }

  if (!reflectedArbitraryOrigin) {
    try {
      const nullCorsRes = await fetchSafe(origin + base.pathname, 'GET', { Origin: 'null' });
      const acao = headerFirst(nullCorsRes.headers, 'access-control-allow-origin');
      const acac = headerFirst(nullCorsRes.headers, 'access-control-allow-credentials');
      if (acao && acao.toLowerCase() === 'null') {
        reflectedNullOrigin = true;
        observedAllowOrigin = acao;
      }
      if (acac && acac.toLowerCase() === 'true') {
        withCredentials = true;
      }
    } catch {
      // Ignore null origin probe failure
    }
  }

  // 3. Read-Only Exposed Sensitive Config / VCS / API Spec Signatures (zero soft-404 false positives)
  const configCandidates: Array<{
    path: string;
    check: (status: number, headers: Record<string, string | string[] | undefined>, body: string) => string | null;
  }> = [
    {
      path: '/.git/HEAD',
      check: (status, headers, body) =>
        status === 200 && !isLikelyHtmlSoft404(headers, body) && /^(?:ref:\s+refs\/heads\/|[0-9a-f]{40}\s*$)/im.test(body.trim())
          ? 'Valid Git HEAD reference exposed publicly'
          : null,
    },
    {
      path: '/.env',
      check: (status, headers, body) =>
        status === 200 &&
        !isLikelyHtmlSoft404(headers, body) &&
        /(?:^|\n)(?:DB_PASSWORD|APP_KEY|APP_SECRET|SECRET_KEY|DATABASE_URL|API_KEY|AWS_SECRET)\s*=/i.test(body)
          ? 'Environment configuration variable assignment exposed publicly'
          : null,
    },
    {
      path: '/openapi.json',
      check: (status, headers, body) => {
        if (status !== 200 || isLikelyHtmlSoft404(headers, body)) return null;
        try {
          const parsed = JSON.parse(body) as { openapi?: unknown; swagger?: unknown; paths?: unknown };
          if ((parsed.openapi || parsed.swagger) && parsed.paths) {
            return 'OpenAPI/Swagger specification publicly downloadable without authentication';
          }
        } catch {
          // Not JSON
        }
        return null;
      },
    },
    {
      path: '/actuator/env',
      check: (status, headers, body) => {
        if (status !== 200 || isLikelyHtmlSoft404(headers, body)) return null;
        return body.includes('"propertySources"') || body.includes('"activeProfiles"')
          ? 'Spring Boot Actuator /env properties exposed'
          : null;
      },
    },
  ];

  const exposedPaths: ActiveEndpointProbe[] = [];
  for (const cand of configCandidates) {
    try {
      const res = await fetchSafe(`${origin}${cand.path}`, 'GET');
      const matchDetail = cand.check(res.statusCode, res.headers, res.body);
      exposedPaths.push({
        path: cand.path,
        method: 'GET',
        statusCode: res.statusCode,
        matched: Boolean(matchDetail),
        detail: matchDetail || `HTTP ${res.statusCode} (protected or absent)`,
      });
    } catch {
      // Unreachable path skipped safely
    }
  }

  // 4. Unauthenticated Read-Only API / Debug / Export Access-Control Check
  const discoveredApiPaths = (passiveTelemetry.passiveHtmlSignals.discoveredPaths || []).filter((p) =>
    /\/(?:api|debug|export|config|users|orders|admin)\b/i.test(p),
  );
  const apiCheckPaths = Array.from(
    new Set(['/api/debug/config', '/api/v1/users/export', ...discoveredApiPaths]),
  ).slice(0, 5);

  const unauthenticatedApiEndpoints: ActiveEndpointProbe[] = [];
  for (const apiPath of apiCheckPaths) {
    try {
      const res = await fetchSafe(`${origin}${apiPath}`, 'GET');
      const ct = (headerFirst(res.headers, 'content-type') || '').toLowerCase();
      if (res.statusCode === 200 && ct.includes('application/json')) {
        try {
          const parsed = JSON.parse(res.body) as Record<string, unknown>;
          const keys = Object.keys(parsed || {});
          const sensitiveKeyHit = keys.some((k) =>
            /debug|env|secret|token|users|export|email|password|config|internal/i.test(k),
          );
          if (sensitiveKeyHit) {
            unauthenticatedApiEndpoints.push({
              path: apiPath,
              method: 'GET',
              statusCode: res.statusCode,
              matched: true,
              detail: `Unauthenticated GET returned HTTP 200 JSON exposing keys: ${keys.slice(0, 6).join(', ')}`,
            });
            continue;
          }
        } catch {
          // Malformed JSON
        }
      }
      unauthenticatedApiEndpoints.push({
        path: apiPath,
        method: 'GET',
        statusCode: res.statusCode,
        matched: false,
        detail: `HTTP ${res.statusCode} (access restricted or not present)`,
      });
    } catch {
      // Skip unreachable candidate
    }
  }

  // 5. Harmless Type-Mismatch Verbose Error Stack-Trace Check
  const errorProbePaths = Array.from(
    new Set([
      ...discoveredApiPaths.slice(0, 2),
      ...(base.pathname !== '/' ? [base.pathname] : []),
      '/api/orders/wh_non_numeric',
    ]),
  ).slice(0, 2);

  let verboseErrorLeakage: ActiveValidationTelemetry['verboseErrorLeakage'] = {
    detected: false,
    path: null,
    statusCode: null,
    signature: null,
  };

  for (const ep of errorProbePaths) {
    const probeUrl = ep.includes('wh_non_numeric')
      ? `${origin}${ep}`
      : `${origin}${ep}${ep.includes('?') ? '&' : '?'}id=wh_non_numeric`;
    try {
      const res = await fetchSafe(probeUrl, 'GET');
      const stackSig =
        /\b(?:SyntaxError|TypeError|ReferenceError|SQLITE_ERROR|UnhandledPromiseRejection|Traceback \(most recent call|at Object\.<anonymous>|node:internal\/)\b/.exec(
          res.body,
        );
      if (res.statusCode >= 500 || stackSig) {
        if (stackSig) {
          verboseErrorLeakage = {
            detected: true,
            path: ep,
            statusCode: res.statusCode,
            signature: sanitizeSingleLineText(stackSig[0], 120),
          };
          break;
        }
      }
    } catch {
      // Ignore error probe failure
    }
  }

  // 6. Harmless Alphanumeric Reflection Hygiene Check (NO HTML/JS/SQL payloads!)
  const reflectionCandidate =
    (passiveTelemetry.passiveHtmlSignals.discoveredPaths || []).find((p) => /search/i.test(p)) ||
    base.pathname;
  let inputReflectionSurface: ActiveValidationTelemetry['inputReflectionSurface'] = {
    detected: false,
    path: null,
    markerReflected: false,
    lacksStrictCsp: !passiveTelemetry.securityHeaders.contentSecurityPolicy,
  };

  try {
    const marker = 'WHPROBE7391SAFE';
    const refUrlObj = new URL(reflectionCandidate, origin);
    refUrlObj.searchParams.set('q', marker);
    const refRes = await fetchSafe(refUrlObj.toString(), 'GET');
    const ct = (headerFirst(refRes.headers, 'content-type') || '').toLowerCase();
    if (refRes.statusCode === 200 && ct.includes('text/html') && refRes.body.includes(marker)) {
      inputReflectionSurface = {
        detected: true,
        path: reflectionCandidate,
        markerReflected: true,
        lacksStrictCsp: !passiveTelemetry.securityHeaders.contentSecurityPolicy,
      };
    }
  } catch {
    // Ignore reflection probe failure
  }

  // 7. Authentication / Login Endpoint Config Posture (read-only metadata check — zero brute-force!)
  const loginCandidate = (passiveTelemetry.passiveHtmlSignals.discoveredPaths || []).find((p) =>
    /\/login|\/signin|\/auth/i.test(p),
  );
  let authRateLimitPosture: ActiveValidationTelemetry['authRateLimitPosture'] = {
    loginPathChecked: null,
    statusCode: null,
    rateLimitHeaderPresent: false,
    cacheControlNoStore: false,
  };

  if (loginCandidate) {
    try {
      const loginRes = await fetchSafe(`${origin}${loginCandidate}`, 'GET');
      const cc = (headerFirst(loginRes.headers, 'cache-control') || '').toLowerCase();
      const hasRl = Boolean(
        headerFirst(loginRes.headers, 'ratelimit-limit') ||
          headerFirst(loginRes.headers, 'x-ratelimit-limit') ||
          headerFirst(loginRes.headers, 'retry-after'),
      );
      authRateLimitPosture = {
        loginPathChecked: loginCandidate,
        statusCode: loginRes.statusCode,
        rateLimitHeaderPresent: hasRl,
        cacheControlNoStore: cc.includes('no-store'),
      };
    } catch {
      // Ignore auth page fetch error
    }
  }

  return {
    validatedAt: new Date().toISOString(),
    targetUrl: origin + base.pathname,
    totalRequestsMade: requestsMade,
    httpMethods: {
      optionsAllowed,
      traceEnabled,
      traceStatus,
    },
    corsReflection: {
      reflectedArbitraryOrigin,
      reflectedNullOrigin,
      withCredentials,
      observedAllowOrigin,
    },
    exposedPaths,
    unauthenticatedApiEndpoints,
    verboseErrorLeakage,
    inputReflectionSurface,
    authRateLimitPosture,
  };
}
