import crypto from 'node:crypto';
import net from 'node:net';

const EPHEMERAL_SESSION_SECRET = crypto.randomBytes(32).toString('hex');

export function getEffectiveSessionSecret(): string {
  const configured = process.env.SESSION_SECRET?.trim();
  if (configured && configured.length >= 32) {
    return configured;
  }
  return EPHEMERAL_SESSION_SECRET;
}

export function validateProductionEnv(env: NodeJS.ProcessEnv = process.env): {
  ok: boolean;
  errors: string[];
} {
  const errors: string[] = [];
  const sessionSecret = env.SESSION_SECRET?.trim() || '';
  if (sessionSecret.length < 32 || /^(change|replace|example|dev|test|my_)/i.test(sessionSecret)) {
    errors.push(
      'SESSION_SECRET must be set to a random value of at least 32 characters in production.',
    );
  }

  const adminPasscode = env.ADMIN_PASSCODE?.trim() || '';
  if (!adminPasscode) {
    errors.push(
      'ADMIN_PASSCODE must be configured in production so unauthenticated first-run claim is disabled.',
    );
  } else {
    const strength = validateAdminPasswordStrength(adminPasscode);
    if (!strength.ok) {
      errors.push(`ADMIN_PASSCODE is too weak: ${strength.error}`);
    }
  }

  const wallet = env.TRON_WALLET_ADDRESS?.trim();
  if (wallet && !validateTronAddress(wallet)) {
    errors.push('TRON_WALLET_ADDRESS is set but is not a valid TRON Base58Check address.');
  }

  return {
    ok: errors.length === 0,
    errors,
  };
}

const TOKEN_TTL_MS = 4 * 60 * 60 * 1000;
const revokedTokenJtis = new Map<string, number>();

export interface TokenRevocationPersistence {
  recordRevokedToken: (jti: string, expiresAt: number) => void;
  isTokenRevoked: (jti: string, now: number) => boolean;
}

let revocationPersistence: TokenRevocationPersistence | null = null;

export function setTokenRevocationPersistence(adapter: TokenRevocationPersistence | null): void {
  revocationPersistence = adapter;
}

function pruneRevokedTokens(now: number): void {
  for (const [jti, exp] of revokedTokenJtis.entries()) {
    if (exp <= now) {
      revokedTokenJtis.delete(jti);
    }
  }
}

export function revokeAdminToken(jti: string, exp: number): void {
  const now = Date.now();
  pruneRevokedTokens(now);
  if (exp > now) {
    revokedTokenJtis.set(jti, exp);
    try {
      revocationPersistence?.recordRevokedToken(jti, exp);
    } catch {
      // In-memory revocation still holds for current process; SQLite logs if needed
    }
  }
}

const COMMON_WEAK_PASSWORDS = new Set([
  'password1234',
  'password123456',
  'admin1234567',
  'administrator',
  'changeme12345',
  'qwertyuiop12',
  '123456789012',
  'whitehat12345',
  'redtime123456',
]);

export function validateAdminPasswordStrength(
  password: unknown,
): { ok: true } | { ok: false; error: string } {
  if (typeof password !== 'string') {
    return { ok: false, error: 'Administrator password is required.' };
  }
  if (password.length < 12 || password.length > 128) {
    return { ok: false, error: 'Password must be between 12 and 128 characters.' };
  }
  const lower = password.toLowerCase();
  if (COMMON_WEAK_PASSWORDS.has(lower) || /^(.)\1{7,}$/.test(password)) {
    return { ok: false, error: 'Choose a less predictable administrator password.' };
  }
  let classes = 0;
  if (/[a-z]/.test(password)) classes += 1;
  if (/[A-Z]/.test(password)) classes += 1;
  if (/[0-9]/.test(password)) classes += 1;
  if (/[^a-zA-Z0-9]/.test(password)) classes += 1;

  if (password.length < 20 && classes < 3) {
    return {
      ok: false,
      error:
        'Password must include at least 3 character classes (uppercase, lowercase, numbers, symbols), or be 20+ characters with 2+ classes.',
    };
  }
  if (classes < 2) {
    return {
      ok: false,
      error: 'Password must mix at least 2 different character types.',
    };
  }
  return { ok: true };
}

export function sanitizeSingleLineText(raw: unknown, maxLen: number): string {
  if (typeof raw !== 'string') return '';
  return raw
    .replace(/[\u0000-\u001F\u007F]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLen);
}

export function sanitizeMultiLineText(raw: unknown, maxLen: number): string {
  if (typeof raw !== 'string') return '';
  return raw
    .replace(/\r\n?/g, '\n')
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '')
    .trim()
    .slice(0, maxLen);
}

export function validateEmail(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const cleaned = raw.trim().toLowerCase();
  if (!cleaned || cleaned.length > 254) return null;
  if (/[\u0000-\u001F\u007F\s]/.test(cleaned)) return null;
  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
  if (!emailRegex.test(cleaned)) return null;
  return cleaned;
}

function isBlockedIpv4(ip: string): boolean {
  const parts = ip.split('.').map((p) => Number.parseInt(p, 10));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 private
  if (a === 192 && b === 0 && parts[2] === 0) return true; // 192.0.0.0/24
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 private
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmarking
  if (a >= 224) return true; // multicast & reserved
  return false;
}

function parseIpv6Words(ip: string): number[] | null {
  let clean = ip.toLowerCase();
  const zoneIdx = clean.indexOf('%');
  if (zoneIdx !== -1) clean = clean.slice(0, zoneIdx);

  // Handle IPv4-embedded suffix (e.g. ::ffff:127.0.0.1)
  const lastColon = clean.lastIndexOf(':');
  if (lastColon !== -1 && clean.slice(lastColon + 1).includes('.')) {
    const ipv4Tail = clean.slice(lastColon + 1);
    if (!net.isIPv4(ipv4Tail)) return null;
    const octets = ipv4Tail.split('.').map((o) => Number.parseInt(o, 10));
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    clean = `${clean.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const dblIdx = clean.indexOf('::');
  if (dblIdx !== -1) {
    if (clean.indexOf('::', dblIdx + 2) !== -1) return null;
    const left = clean.slice(0, dblIdx).split(':').filter(Boolean);
    const right = clean.slice(dblIdx + 2).split(':').filter(Boolean);
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    const expanded = [...left, ...Array<string>(missing).fill('0'), ...right];
    if (expanded.length !== 8) return null;
    const words = expanded.map((h) => Number.parseInt(h, 16));
    return words.some((w) => Number.isNaN(w) || w < 0 || w > 0xffff) ? null : words;
  }

  const parts = clean.split(':');
  if (parts.length !== 8) return null;
  const words = parts.map((h) => Number.parseInt(h, 16));
  return words.some((w) => Number.isNaN(w) || w < 0 || w > 0xffff) ? null : words;
}

function wordsToIpv4String(w6: number, w7: number): string {
  return `${(w6 >> 8) & 0xff}.${w6 & 0xff}.${(w7 >> 8) & 0xff}.${w7 & 0xff}`;
}

function isBlockedIpv6(ip: string): boolean {
  const words = parseIpv6Words(ip);
  if (!words) return true;

  const isZeroPrefix6 =
    words[0] === 0 &&
    words[1] === 0 &&
    words[2] === 0 &&
    words[3] === 0 &&
    words[4] === 0;

  // ::/128 (unspecified) and ::1/128 (loopback)
  if (isZeroPrefix6 && words[5] === 0 && words[6] === 0 && (words[7] === 0 || words[7] === 1)) {
    return true;
  }
  // ::ffff:0:0/96 (IPv4-mapped) and ::/96 (IPv4-compatible)
  if (isZeroPrefix6 && (words[5] === 0xffff || words[5] === 0)) {
    return isBlockedIpv4(wordsToIpv4String(words[6], words[7]));
  }
  // 64:ff9b::/96 (NAT64) and 64:ff9b:1::/48 (local NAT64)
  if (words[0] === 0x0064 && words[1] === 0xff9b) {
    if (words[2] === 0 && words[3] === 0 && words[4] === 0 && words[5] === 0) {
      return isBlockedIpv4(wordsToIpv4String(words[6], words[7]));
    }
    if (words[2] === 1) return true;
  }
  // 100::/64 (Discard-Only)
  if (words[0] === 0x0100 && words[1] === 0 && words[2] === 0 && words[3] === 0) {
    return true;
  }
  // 2001:0000::/32 (Teredo) and 2001:0db8::/32 (Documentation)
  if (words[0] === 0x2001 && (words[1] === 0x0000 || words[1] === 0x0db8)) {
    return true;
  }
  // 2002::/16 (6to4 embeds IPv4 in words[1] and words[2])
  if (words[0] === 0x2002) {
    return isBlockedIpv4(wordsToIpv4String(words[1], words[2]));
  }
  // fc00::/7 (Unique Local), fe80::/10 (Link-Local), fec0::/10 (Site-Local), ff00::/8 (Multicast)
  if ((words[0] & 0xfe00) === 0xfc00) return true;
  if ((words[0] & 0xffc0) === 0xfe80) return true;
  if ((words[0] & 0xffc0) === 0xfec0) return true;
  if ((words[0] & 0xff00) === 0xff00) return true;

  return false;
}

export function isBlockedIp(ip: string): boolean {
  const ipType = net.isIP(ip);
  if (ipType === 4) return isBlockedIpv4(ip);
  if (ipType === 6) return isBlockedIpv6(ip);
  return true;
}

export function validateTargetUrl(
  raw: unknown,
): { ok: true; url: string; hostname: string } | { ok: false; error: string } {
  if (typeof raw !== 'string') {
    return { ok: false, error: 'Website URL is required.' };
  }
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 512) {
    return { ok: false, error: 'Website URL must be between 1 and 512 characters.' };
  }
  if (/[\u0000-\u001F\u007F]/.test(trimmed)) {
    return { ok: false, error: 'Website URL contains invalid control characters.' };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: 'Enter a valid http:// or https:// website URL.' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, error: 'Only http:// and https:// URLs are permitted.' };
  }

  if (parsed.username || parsed.password) {
    return { ok: false, error: 'Embedded credentials in URLs are not permitted.' };
  }

  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!hostname) {
    return { ok: false, error: 'Website hostname is missing.' };
  }

  if (
    hostname === 'localhost' ||
    hostname.endsWith('.localhost') ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal') ||
    hostname.endsWith('.arpa')
  ) {
    return { ok: false, error: 'Localhost and internal hostnames cannot be submitted.' };
  }

  const ipType = net.isIP(hostname);
  if (ipType === 4 && isBlockedIpv4(hostname)) {
    return { ok: false, error: 'Private, loopback, or metadata IPv4 addresses are not permitted.' };
  }
  if (ipType === 6 && isBlockedIpv6(hostname)) {
    return { ok: false, error: 'Private, loopback, or link-local IPv6 addresses are not permitted.' };
  }
  if (ipType === 0 && !hostname.includes('.')) {
    return { ok: false, error: 'Enter a fully qualified domain name (e.g. https://yourdomain.com).' };
  }

  if (parsed.port && !['80', '443', '8080', '8443'].includes(parsed.port)) {
    return { ok: false, error: 'Only standard web ports (80, 443, 8080, 8443) are permitted.' };
  }

  parsed.hash = '';
  return {
    ok: true,
    url: parsed.toString(),
    hostname,
  };
}

export function isHostnameInScope(candidateHostname: string, authorizedHostname: string): boolean {
  const cand = candidateHostname.trim().toLowerCase().replace(/\.$/, '').replace(/^\[|\]$/g, '');
  const auth = authorizedHostname.trim().toLowerCase().replace(/\.$/, '').replace(/^\[|\]$/g, '');
  if (!cand || !auth) return false;
  if (cand === auth) return true;
  if (net.isIP(cand) || net.isIP(auth)) return false;
  // Allow only canonical apex <-> www equivalence within the authorized domain
  return cand === `www.${auth}` || auth === `www.${cand}`;
}

function ipv4ToUint32(ip: string): number | null {
  if (net.isIPv4(ip) === false) return null;
  const parts = ip.split('.').map((p) => Number.parseInt(p, 10));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return null;
  return (((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0);
}

export function isIpInIpv4Cidr(ip: string, cidr: string): boolean {
  const slashIdx = cidr.indexOf('/');
  if (slashIdx === -1) return false;
  const networkIp = cidr.slice(0, slashIdx).trim();
  const prefixLen = Number.parseInt(cidr.slice(slashIdx + 1).trim(), 10);
  if (Number.isNaN(prefixLen) || prefixLen < 0 || prefixLen > 32) return false;
  const ipNum = ipv4ToUint32(ip.trim());
  const netNum = ipv4ToUint32(networkIp);
  if (ipNum === null || netNum === null) return false;
  if (prefixLen === 0) return true;
  const mask = (~0 << (32 - prefixLen)) >>> 0;
  return (ipNum & mask) === (netNum & mask);
}

export function validateAllowlistPattern(
  kind: 'domain' | 'ipv4' | 'ipv6' | 'cidr',
  rawValue: unknown,
): { ok: true; value: string } | { ok: false; error: string } {
  if (typeof rawValue !== 'string') {
    return { ok: false, error: 'Allowlist target value is required.' };
  }
  const clean = rawValue.trim().toLowerCase().replace(/\.$/, '').replace(/^\[|\]$/g, '');
  if (!clean || clean.length > 255 || /[\u0000-\u0020]/.test(clean)) {
    return { ok: false, error: 'Allowlist value contains invalid characters or length.' };
  }

  if (kind === 'domain') {
    if (
      clean === 'localhost' ||
      clean.endsWith('.localhost') ||
      clean.endsWith('.local') ||
      clean.endsWith('.internal') ||
      clean.endsWith('.arpa') ||
      net.isIP(clean) !== 0 ||
      !clean.includes('.') ||
      !/^[a-z0-9.-]+$/.test(clean)
    ) {
      return { ok: false, error: 'Enter a valid public domain name (e.g. example.com).' };
    }
    return { ok: true, value: clean };
  }

  if (kind === 'ipv4') {
    if (!net.isIPv4(clean) || isBlockedIpv4(clean)) {
      return { ok: false, error: 'Enter a valid public IPv4 address (private/loopback blocked).' };
    }
    return { ok: true, value: clean };
  }

  if (kind === 'ipv6') {
    if (!net.isIPv6(clean) || isBlockedIpv6(clean)) {
      return { ok: false, error: 'Enter a valid public IPv6 address (private/loopback blocked).' };
    }
    return { ok: true, value: clean };
  }

  // cidr (IPv4 CIDR)
  const slashIdx = clean.indexOf('/');
  if (slashIdx === -1) {
    return { ok: false, error: 'CIDR notation required (e.g. 203.0.113.0/24).' };
  }
  const baseIp = clean.slice(0, slashIdx).trim();
  const prefix = Number.parseInt(clean.slice(slashIdx + 1).trim(), 10);
  if (!net.isIPv4(baseIp) || Number.isNaN(prefix) || prefix < 16 || prefix > 32) {
    return { ok: false, error: 'Only public IPv4 /16 to /32 CIDR blocks are permitted.' };
  }
  if (isBlockedIpv4(baseIp)) {
    return { ok: false, error: 'Private, loopback, or metadata CIDR blocks are blocked.' };
  }
  return { ok: true, value: `${baseIp}/${prefix}` };
}

export function matchesAllowlistEntry(
  hostname: string,
  resolvedIp: string | null,
  entry: { kind: 'domain' | 'ipv4' | 'ipv6' | 'cidr'; value: string },
): boolean {
  if (entry.kind === 'domain') {
    return isHostnameInScope(hostname, entry.value);
  }
  if (!resolvedIp) return false;
  if (entry.kind === 'ipv4' || entry.kind === 'ipv6') {
    return resolvedIp.trim().toLowerCase() === entry.value.trim().toLowerCase();
  }
  if (entry.kind === 'cidr') {
    return isIpInIpv4Cidr(resolvedIp, entry.value);
  }
  return false;
}

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

function decodeBase58(raw: string): Buffer | null {
  let num = 0n;
  for (const ch of raw) {
    const idx = BASE58_ALPHABET.indexOf(ch);
    if (idx === -1) return null;
    num = num * 58n + BigInt(idx);
  }
  const bytes: number[] = [];
  while (num > 0n) {
    bytes.unshift(Number(num & 0xffn));
    num >>= 8n;
  }
  for (const ch of raw) {
    if (ch === '1') bytes.unshift(0);
    else break;
  }
  return Buffer.from(bytes);
}

function encodeBase58(bytes: Buffer): string {
  let num = 0n;
  for (const b of bytes) {
    num = (num << 8n) + BigInt(b);
  }
  let encoded = '';
  while (num > 0n) {
    const rem = Number(num % 58n);
    encoded = BASE58_ALPHABET[rem] + encoded;
    num /= 58n;
  }
  for (const b of bytes) {
    if (b === 0) encoded = `1${encoded}`;
    else break;
  }
  return encoded;
}

export function tronBase58ToHex(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!/^T[1-9A-HJ-NP-Za-km-z]{33}$/.test(trimmed)) return null;
  const decoded = decodeBase58(trimmed);
  if (!decoded || decoded.length !== 25) return null;
  const payload = decoded.subarray(0, 21);
  if (payload[0] !== 0x41) return null;
  const checksum = decoded.subarray(21);
  const hash1 = crypto.createHash('sha256').update(payload).digest();
  const hash2 = crypto.createHash('sha256').update(hash1).digest().subarray(0, 4);
  if (!crypto.timingSafeEqual(checksum, hash2)) return null;
  return payload.toString('hex').toLowerCase();
}

export function tronHexToBase58(rawHex: string): string | null {
  let clean = rawHex.trim().toLowerCase().replace(/^0x/, '');
  if (clean.length === 40) {
    clean = `41${clean}`;
  }
  if (!/^41[0-9a-f]{40}$/.test(clean)) return null;
  const payload = Buffer.from(clean, 'hex');
  const hash1 = crypto.createHash('sha256').update(payload).digest();
  const hash2 = crypto.createHash('sha256').update(hash1).digest().subarray(0, 4);
  return encodeBase58(Buffer.concat([payload, hash2]));
}

export function validateTronAddress(raw: unknown): boolean {
  return tronBase58ToHex(raw) !== null;
}

export function validateTxid(raw: unknown): boolean {
  if (typeof raw !== 'string') return false;
  return /^[a-fA-F0-9]{64}$/.test(raw.trim());
}

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const [, salt, expectedHex] = parts;
  if (!salt || !expectedHex) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(expectedHex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

export function verifyEnvPasscode(candidate: string, configured: string): boolean {
  const a = crypto.createHash('sha256').update(candidate).digest();
  const b = crypto.createHash('sha256').update(configured).digest();
  return crypto.timingSafeEqual(a, b);
}

export function generateRandomToken(bytes = 24): string {
  return crypto.randomBytes(bytes).toString('hex');
}

export function hashAccessToken(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}

export function verifyAccessToken(token: string, expectedHash: string): boolean {
  if (!token || !expectedHash) return false;
  const actual = crypto.createHash('sha256').update(token).digest();
  const expected = Buffer.from(expectedHash, 'hex');
  if (actual.length !== expected.length) return false;
  return crypto.timingSafeEqual(actual, expected);
}

export interface AdminTokenPayload {
  sub: 'admin';
  iat: number;
  exp: number;
  jti: string;
}

export function signAdminToken(): { token: string; expiresAt: string } {
  const now = Date.now();
  const exp = now + TOKEN_TTL_MS;
  const payload: AdminTokenPayload = {
    sub: 'admin',
    iat: now,
    exp,
    jti: crypto.randomBytes(12).toString('hex'),
  };
  const payloadB64 = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', getEffectiveSessionSecret())
    .update(payloadB64)
    .digest('base64url');
  return {
    token: `${payloadB64}.${sig}`,
    expiresAt: new Date(exp).toISOString(),
  };
}

export function verifyAdminToken(token: string): AdminTokenPayload | null {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payloadB64, sigB64] = parts;
  if (!payloadB64 || !sigB64) return null;

  const expectedSig = crypto
    .createHmac('sha256', getEffectiveSessionSecret())
    .update(payloadB64)
    .digest();
  let providedSig: Buffer;
  try {
    providedSig = Buffer.from(sigB64, 'base64url');
  } catch {
    return null;
  }
  if (providedSig.length !== expectedSig.length) return null;
  if (!crypto.timingSafeEqual(providedSig, expectedSig)) return null;

  try {
    const parsed = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as AdminTokenPayload;
    const now = Date.now();
    if (
      parsed.sub !== 'admin' ||
      typeof parsed.exp !== 'number' ||
      typeof parsed.iat !== 'number' ||
      typeof parsed.jti !== 'string' ||
      parsed.jti.length < 16
    ) {
      return null;
    }
    if (parsed.iat > now + 60_000 || now > parsed.exp) return null;
    pruneRevokedTokens(now);
    if (revokedTokenJtis.has(parsed.jti)) return null;
    if (revocationPersistence?.isTokenRevoked(parsed.jti, now)) {
      revokedTokenJtis.set(parsed.jti, parsed.exp);
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export function formatSafeReportText(order: {
  id: string;
  url: string;
  hostname: string;
  email: string;
  authorization: string;
  ownershipVerifiedAt?: string | null;
  testingAuthorizedAt?: string | null;
  authorizationVerifiedAt: string | null;
  verificationMethod?: string | null;
  assessmentMode?: string | null;
  report: {
    created: string;
    model?: string;
    overallRiskRating?: string;
    summary: string;
    reportLink?: string;
    findings?: Array<{
      id: string;
      title: string;
      severity: string;
      confidence?: string;
      affectedComponent?: string;
      verificationStatus?: string;
      evidence: string;
      impact: string;
      remediation: string;
      codeExample?: string;
    }>;
    passedControls?: string[];
    items: Array<{ name: string; status: string; detail: string }>;
  };
  retest?: {
    testedAt: string;
    changesDetected?: boolean;
    verificationOutcome?: string;
    summary: string;
    findingResults?: Array<{
      findingId: string;
      title: string;
      status: string;
      evidence: string;
    }>;
    resolvedFindings: string[];
    remainingFindings: string[];
    newFindings: string[];
  } | null;
}): string {
  const cleanLine = (value: string) => sanitizeSingleLineText(value, 500);
  const cleanBlock = (value: string) =>
    sanitizeMultiLineText(value, 2500)
      .split('\n')
      .map((line) => `  ${line}`)
      .join('\n');

  const lines: string[] = [
    'WHITEHAT AGENCY — AI-ASSISTED AUTHORIZED SECURITY AUDIT REPORT',
    `Order ID: ${cleanLine(order.id)}`,
    `Target Website: ${cleanLine(order.url)}`,
    `Verified Hostname: ${cleanLine(order.hostname)}`,
    `Client Contact: ${cleanLine(order.email)}`,
    `Report Generated: ${cleanLine(order.report.created)}`,
    `Domain Ownership Verified: ${cleanLine(order.ownershipVerifiedAt || order.authorizationVerifiedAt || 'Pending')}`,
    `Testing Scope Authorized: ${cleanLine(order.testingAuthorizedAt || order.authorizationVerifiedAt || 'Pending')}`,
    ...(order.assessmentMode ? [`Assessment Mode: ${cleanLine(order.assessmentMode)}`] : []),
    ...(order.verificationMethod
      ? [`Payment Verification Method: ${cleanLine(order.verificationMethod)}`]
      : []),
    ...(order.report.overallRiskRating
      ? [`Overall Risk Rating: ${cleanLine(order.report.overallRiskRating)}`]
      : []),
    ...(order.report.model ? [`Analysis Engine: ${cleanLine(order.report.model)}`] : []),
    ...(order.report.reportLink ? [`Reference Link: ${cleanLine(order.report.reportLink)}`] : []),
    '',
    'Authorization Declaration:',
    cleanBlock(order.authorization),
    '',
    'Executive Summary:',
    cleanBlock(order.report.summary),
  ];

  if (order.report.findings && order.report.findings.length > 0) {
    lines.push('', 'Confirmed Findings (Severity Classified):');
    for (const f of order.report.findings) {
      lines.push(
        `- [${cleanLine(f.severity)}] ${cleanLine(f.id)} ${cleanLine(f.title)}`,
        ...(f.confidence ? [`  Confidence: ${cleanLine(f.confidence)}`] : []),
        ...(f.affectedComponent ? [`  Affected Component: ${cleanLine(f.affectedComponent)}`] : []),
        ...(f.verificationStatus ? [`  Verification Status: ${cleanLine(f.verificationStatus)}`] : []),
        `  Evidence: ${cleanLine(f.evidence)}`,
        `  Impact: ${cleanLine(f.impact)}`,
        `  Remediation: ${cleanLine(f.remediation)}`,
      );
      if (f.codeExample) {
        lines.push('  Fix Example:', cleanBlock(f.codeExample));
      }
    }
  }

  if (order.report.passedControls && order.report.passedControls.length > 0) {
    lines.push('', 'Verified Controls:');
    for (const c of order.report.passedControls) {
      lines.push(`- ${cleanLine(c)}`);
    }
  }

  lines.push(
    '',
    'Observed Technical Checks:',
    ...order.report.items.flatMap((item, idx) => [
      `${idx + 1}. ${cleanLine(item.name)} [${cleanLine(item.status)}]`,
      `   ${cleanLine(item.detail)}`,
    ]),
  );

  if (order.retest) {
    lines.push(
      '',
      'Post-Remediation Re-Test Verification:',
      `Re-Test Date: ${cleanLine(order.retest.testedAt)}`,
      ...(order.retest.verificationOutcome
        ? [`Verification Outcome: ${cleanLine(order.retest.verificationOutcome)}`]
        : []),
      cleanBlock(order.retest.summary),
      `Resolved: ${order.retest.resolvedFindings.map(cleanLine).join(', ') || 'None'}`,
      `Remaining: ${order.retest.remainingFindings.map(cleanLine).join(', ') || 'None'}`,
      `New: ${order.retest.newFindings.map(cleanLine).join(', ') || 'None'}`,
    );
    if (order.retest.findingResults && order.retest.findingResults.length > 0) {
      lines.push('Per-Finding Re-Test Evidence:');
      for (const fr of order.retest.findingResults) {
        lines.push(
          `- ${cleanLine(fr.findingId)} ${cleanLine(fr.title)}: ${cleanLine(fr.status.toUpperCase())} (${cleanLine(fr.evidence)})`,
        );
      }
    }
  }

  lines.push(
    '',
    'Scope Notice: Only safe, non-destructive passive/observational checks were performed within the verified authorization scope.',
  );
  return lines.join('\n');
}
