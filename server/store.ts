import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type { ActiveValidationTelemetry } from './activeValidator.ts';
import type { PassiveAuditTelemetry } from './scanner.ts';
import { validateTronAddress } from './security.ts';

export type OrderStatus =
  | 'awaiting_payment'
  | 'payment_pending'
  | 'payment_confirmed'
  | 'payment_rejected'
  | 'report_prepared';

export type RemediationStatus =
  | 'awaiting_payment'
  | 'payment_pending'
  | 'in_progress'
  | 'completed'
  | 'rejected';

export type PaymentVerificationMethod = 'blockchain_auto' | 'admin_manual' | 'none';
export type AssessmentMode = 'passive_zap_baseline' | 'safe_active_validation';

export interface PaymentVerificationRecord {
  method: PaymentVerificationMethod;
  verifiedAt: string;
  network: string;
  contractAddress: string | null;
  recipientAddress: string | null;
  amountUsdt: number | null;
  confirmedOnChain: boolean | null;
  blockNumber: number | null;
  detail: string;
}

export interface ReportItem {
  name: string;
  status: string;
  detail: string;
}

export interface AuditFinding {
  id: string;
  controlKey?: string;
  title: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low' | 'Info';
  confidence?: 'Confirmed' | 'High' | 'Medium' | 'Low';
  affectedComponent?: string;
  verificationStatus?: 'Verified' | 'Needs Review';
  evidence: string;
  impact: string;
  remediation: string;
  codeExample?: string;
}

export interface SecurityReport {
  created: string;
  preparedBy: string;
  model?: string;
  assessmentMode?: AssessmentMode;
  overallRiskRating?: string;
  summary: string;
  reportLink: string;
  findings?: AuditFinding[];
  rejectedHallucinations?: string[];
  passedControls?: string[];
  items: ReportItem[];
}

export interface RemediationHistoryEntry {
  timestamp: string;
  actor: 'client' | 'admin' | 'system';
  status: RemediationStatus;
  note: string;
  txid?: string;
}

export interface RemediationRecord {
  id: string;
  packageId: 'headers_tls' | 'full_hardening';
  packageLabel: string;
  amountUsd: number;
  notes: string;
  txid: string;
  status: RemediationStatus;
  requestedAt: string;
  paidAt: string | null;
  verificationMethod?: PaymentVerificationMethod;
  paymentVerification?: PaymentVerificationRecord | null;
  completedAt: string | null;
  completionSummary: string;
  rejectionReason: string;
  history: RemediationHistoryEntry[];
}

export interface RetestFindingResult {
  findingId: string;
  controlKey: string;
  title: string;
  status: 'resolved' | 'unresolved';
  evidence: string;
}

export interface RetestReport {
  testedAt: string;
  changesDetected: boolean;
  verificationOutcome: 'all_verified_fixed' | 'partially_fixed' | 'no_changes_detected';
  summary: string;
  findingResults: RetestFindingResult[];
  resolvedFindings: string[];
  remainingFindings: string[];
  newFindings: string[];
  telemetry: PassiveAuditTelemetry;
}

export type OwnershipMethod = 'dns_txt' | 'well_known' | 'admin_manual' | 'none';

export interface ScopeAllowlistEntry {
  id: string;
  kind: 'domain' | 'ipv4' | 'ipv6' | 'cidr';
  value: string;
  label: string;
  verifiedOwnership: boolean;
  testingAuthorized: boolean;
  allowSafeActiveChecks: boolean;
  active: boolean;
  expiresAt: string | null;
  createdAt: string;
}

export interface OrderRecord {
  id: string;
  url: string;
  hostname: string;
  email: string;
  name: string;
  authorization: string;
  consentAcceptedAt: string;
  verifyToken: string;
  ownershipVerified: boolean;
  ownershipVerifiedAt: string | null;
  ownershipMethod: OwnershipMethod;
  ownershipDetail: string;
  testingAuthorized: boolean;
  testingAuthorizedAt: string | null;
  authorizationVerified: boolean;
  authorizationVerifiedAt: string | null;
  authorizationNotes: string;
  assessmentMode: AssessmentMode;
  allowSafeActiveChecks: boolean;
  amount: number;
  txid: string;
  txSubmittedAt: string | null;
  status: OrderStatus;
  rejectionReason: string;
  created: string;
  paidAt: string | null;
  verificationMethod: PaymentVerificationMethod;
  paymentVerification: PaymentVerificationRecord | null;
  clientTokenHash: string;
  telemetry: PassiveAuditTelemetry | null;
  activeValidation: ActiveValidationTelemetry | null;
  auditError: string;
  report: SecurityReport | null;
  remediation: RemediationRecord | null;
  remediations: RemediationRecord[];
  retest: RetestReport | null;
}

export interface AuditEvent {
  id: string;
  timestamp: string;
  actor: 'client' | 'admin' | 'system';
  action: string;
  orderId: string | null;
  detail: string;
}

export interface NotificationOutboxItem {
  id: string;
  createdAt: string;
  recipientEmail: string;
  orderId: string;
  event:
    | 'order_created'
    | 'payment_confirmed'
    | 'payment_rejected'
    | 'report_ready'
    | 'remediation_requested'
    | 'remediation_completed'
    | 'retest_completed';
  deliveryState: 'queued_no_mail_provider' | 'sent' | 'failed';
  note: string;
}

export interface StoreData {
  adminPasswordHash: string | null;
  adminClaimedAt: string | null;
  walletAddress: string;
  allowlist: ScopeAllowlistEntry[];
  orders: OrderRecord[];
  auditLog: AuditEvent[];
  notifications: NotificationOutboxItem[];
}

function getDefaultWallet(): string {
  return process.env.TRON_WALLET_ADDRESS && validateTronAddress(process.env.TRON_WALLET_ADDRESS)
    ? process.env.TRON_WALLET_ADDRESS.trim()
    : 'TKesNbL4xpVjtAMsh5ZFVxsmreSKzinU2D';
}

export const FIXED_ORDER_PRICE_USD = 15;

export const REMEDIATION_PACKAGES = {
  headers_tls: {
    id: 'headers_tls' as const,
    label: 'TLS & Security Headers Hardening',
    amountUsd: 45,
    description: 'Configure HSTS, CSP, frame protections, cookie flags, and TLS redirect rules.',
  },
  full_hardening: {
    id: 'full_hardening' as const,
    label: 'Full Security & DNS Remediation Pack',
    amountUsd: 95,
    description: 'Complete header, TLS, cookie, CORS, SPF/DMARC DNS, and configuration remediation.',
  },
};

function normalizeRemediationRecord(raw: Partial<RemediationRecord>, fallbackIdx: number): RemediationRecord {
  const pkgId = raw.packageId === 'full_hardening' ? 'full_hardening' : 'headers_tls';
  const pkg = REMEDIATION_PACKAGES[pkgId];
  const status: RemediationStatus =
    raw.status && ['awaiting_payment', 'payment_pending', 'in_progress', 'completed', 'rejected'].includes(raw.status)
      ? raw.status
      : 'awaiting_payment';
  const requestedAt = typeof raw.requestedAt === 'string' ? raw.requestedAt : new Date().toISOString();
  const history = Array.isArray(raw.history)
    ? raw.history
    : [
        {
          timestamp: requestedAt,
          actor: 'client' as const,
          status,
          note: typeof raw.notes === 'string' && raw.notes ? raw.notes : pkg.label,
          ...(typeof raw.txid === 'string' && raw.txid ? { txid: raw.txid } : {}),
        },
      ];

  return {
    id: typeof raw.id === 'string' && raw.id ? raw.id : `REM-MIGRATED-${fallbackIdx + 1}`,
    packageId: pkgId,
    packageLabel: typeof raw.packageLabel === 'string' && raw.packageLabel ? raw.packageLabel : pkg.label,
    amountUsd: typeof raw.amountUsd === 'number' ? raw.amountUsd : pkg.amountUsd,
    notes: typeof raw.notes === 'string' ? raw.notes : '',
    txid: typeof raw.txid === 'string' ? raw.txid : '',
    status,
    requestedAt,
    paidAt: typeof raw.paidAt === 'string' ? raw.paidAt : null,
    verificationMethod: raw.verificationMethod ?? (raw.paidAt ? 'admin_manual' : 'none'),
    paymentVerification: raw.paymentVerification ?? null,
    completedAt: typeof raw.completedAt === 'string' ? raw.completedAt : null,
    completionSummary: typeof raw.completionSummary === 'string' ? raw.completionSummary : '',
    rejectionReason: typeof raw.rejectionReason === 'string' ? raw.rejectionReason : '',
    history,
  };
}

function normalizeOrderRecord(o: Partial<OrderRecord>): OrderRecord {
  const legacyBoth = Boolean(o.authorizationVerified);
  const ownershipVerified =
    typeof o.ownershipVerified === 'boolean' ? o.ownershipVerified : legacyBoth;
  const testingAuthorized =
    typeof o.testingAuthorized === 'boolean' ? o.testingAuthorized : legacyBoth;
  const remediationsRaw = Array.isArray(o.remediations)
    ? o.remediations
    : o.remediation
      ? [o.remediation]
      : [];
  const remediations = remediationsRaw.map((r, idx) => normalizeRemediationRecord(r, idx));
  const latestRemediation = remediations.length > 0 ? remediations[0] : null;
  const paidAt = typeof o.paidAt === 'string' ? o.paidAt : null;

  return {
    ...(o as OrderRecord),
    ownershipVerified,
    ownershipVerifiedAt:
      typeof o.ownershipVerifiedAt === 'string'
        ? o.ownershipVerifiedAt
        : ownershipVerified
          ? o.authorizationVerifiedAt ?? null
          : null,
    ownershipMethod: o.ownershipMethod ?? (ownershipVerified ? 'admin_manual' : 'none'),
    ownershipDetail: typeof o.ownershipDetail === 'string' ? o.ownershipDetail : '',
    testingAuthorized,
    testingAuthorizedAt:
      typeof o.testingAuthorizedAt === 'string'
        ? o.testingAuthorizedAt
        : testingAuthorized
          ? o.authorizationVerifiedAt ?? null
          : null,
    authorizationVerified: ownershipVerified && testingAuthorized,
    assessmentMode:
      o.assessmentMode === 'safe_active_validation'
        ? 'safe_active_validation'
        : 'passive_zap_baseline',
    allowSafeActiveChecks: Boolean(o.allowSafeActiveChecks),
    paidAt,
    verificationMethod: o.verificationMethod ?? (paidAt ? 'admin_manual' : 'none'),
    paymentVerification: o.paymentVerification ?? null,
    telemetry: o.telemetry ?? null,
    activeValidation: o.activeValidation ?? null,
    auditError: typeof o.auditError === 'string' ? o.auditError : '',
    remediations,
    remediation: latestRemediation,
    retest: o.retest ?? null,
  };
}

export class PersistentStore {
  private readonly filePath: string;
  private readonly sqlitePath: string;
  private readonly legacyJsonPath: string | null;
  private db: DatabaseSync | null = null;
  private state: StoreData;
  private corrupted = false;
  private corruptionError: string | null = null;
  private closed = false;

  constructor(filePath: string = process.env.SQLITE_DB_PATH?.trim() || 'data/store.sqlite') {
    this.filePath = path.resolve(filePath);
    if (this.filePath.toLowerCase().endsWith('.json')) {
      this.legacyJsonPath = this.filePath;
      this.sqlitePath = this.filePath.replace(/\.json$/i, '.sqlite');
    } else {
      this.legacyJsonPath = null;
      this.sqlitePath = this.filePath;
    }
    this.state = this.initialize();
  }

  private createDefaultState(): StoreData {
    return {
      adminPasswordHash: null,
      adminClaimedAt: null,
      walletAddress: getDefaultWallet(),
      allowlist: [],
      orders: [],
      auditLog: [],
      notifications: [],
    };
  }

  public isCorrupted(): boolean {
    return this.corrupted;
  }

  public getCorruptionError(): string | null {
    return this.corruptionError;
  }

  public getSqlitePath(): string {
    return this.sqlitePath;
  }

  private parseLegacyJsonFile(jsonPath: string): { ok: true; data: StoreData } | { ok: false; error: string } {
    let raw = '';
    try {
      raw = fs.readFileSync(jsonPath, 'utf8');
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : 'Unable to read store file.' };
    }
    if (!raw.trim()) {
      return { ok: false, error: 'Existing store file is empty or truncated.' };
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      return { ok: false, error: 'Existing store file contains malformed JSON.' };
    }
    if (
      typeof parsed !== 'object' ||
      parsed === null ||
      Array.isArray(parsed) ||
      !Array.isArray((parsed as Partial<StoreData>).orders)
    ) {
      return { ok: false, error: 'Existing store file failed structural schema validation.' };
    }
    const validParsed = parsed as Partial<StoreData>;
    return {
      ok: true,
      data: {
        adminPasswordHash: typeof validParsed.adminPasswordHash === 'string' ? validParsed.adminPasswordHash : null,
        adminClaimedAt: typeof validParsed.adminClaimedAt === 'string' ? validParsed.adminClaimedAt : null,
        walletAddress:
          typeof validParsed.walletAddress === 'string' && validateTronAddress(validParsed.walletAddress)
            ? validParsed.walletAddress
            : getDefaultWallet(),
        allowlist: Array.isArray(validParsed.allowlist) ? validParsed.allowlist : [],
        orders: (validParsed.orders || []).map((o) => normalizeOrderRecord(o)),
        auditLog: Array.isArray(validParsed.auditLog) ? validParsed.auditLog : [],
        notifications: Array.isArray(validParsed.notifications) ? validParsed.notifications : [],
      },
    };
  }

  private runMigrations(db: DatabaseSync): void {
    db.exec(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        version INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        applied_at TEXT NOT NULL
      );
    `);

    const appliedRows = db.prepare('SELECT version FROM schema_migrations').all() as Array<{ version: number }>;
    const applied = new Set(appliedRows.map((r) => r.version));

    if (!applied.has(1)) {
      db.exec('BEGIN IMMEDIATE');
      try {
        db.exec(`
          CREATE TABLE IF NOT EXISTS app_settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
          );

          CREATE TABLE IF NOT EXISTS orders (
            id TEXT PRIMARY KEY,
            hostname TEXT NOT NULL,
            status TEXT NOT NULL,
            txid TEXT NOT NULL,
            created TEXT NOT NULL,
            sort_index INTEGER NOT NULL DEFAULT 0,
            data TEXT NOT NULL
          );

          CREATE INDEX IF NOT EXISTS idx_orders_status ON orders(status);
          CREATE INDEX IF NOT EXISTS idx_orders_created ON orders(created);

          CREATE TABLE IF NOT EXISTS used_txids (
            txid TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            order_id TEXT NOT NULL,
            target_id TEXT NOT NULL,
            recorded_at TEXT NOT NULL
          );

          CREATE TABLE IF NOT EXISTS revoked_tokens (
            jti TEXT PRIMARY KEY,
            expires_at INTEGER NOT NULL
          );

          CREATE TABLE IF NOT EXISTS audit_log (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            id TEXT NOT NULL UNIQUE,
            timestamp TEXT NOT NULL,
            actor TEXT NOT NULL,
            action TEXT NOT NULL,
            order_id TEXT,
            detail TEXT NOT NULL
          );

          CREATE TABLE IF NOT EXISTS notifications (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            id TEXT NOT NULL UNIQUE,
            created_at TEXT NOT NULL,
            recipient_email TEXT NOT NULL,
            order_id TEXT NOT NULL,
            event TEXT NOT NULL,
            delivery_state TEXT NOT NULL,
            note TEXT NOT NULL
          );
        `);

        db.prepare('INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)').run(
          1,
          '001_initial_schema',
          new Date().toISOString(),
        );
        db.exec('COMMIT');
      } catch (err) {
        try {
          db.exec('ROLLBACK');
        } catch {
          // Ignore rollback failure
        }
        throw err;
      }
    }

    if (!applied.has(2)) {
      db.exec('BEGIN IMMEDIATE');
      try {
        db.exec(`
          CREATE TABLE IF NOT EXISTS scope_allowlist (
            id TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            value TEXT NOT NULL,
            label TEXT NOT NULL,
            verified_ownership INTEGER NOT NULL DEFAULT 0,
            testing_authorized INTEGER NOT NULL DEFAULT 0,
            allow_safe_active INTEGER NOT NULL DEFAULT 0,
            active INTEGER NOT NULL DEFAULT 1,
            expires_at TEXT,
            created_at TEXT NOT NULL
          );
          CREATE INDEX IF NOT EXISTS idx_allowlist_value ON scope_allowlist(value);
        `);

        db.prepare('INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)').run(
          2,
          '002_scope_allowlist',
          new Date().toISOString(),
        );
        db.exec('COMMIT');
      } catch (err) {
        try {
          db.exec('ROLLBACK');
        } catch {
          // Ignore rollback failure
        }
        throw err;
      }
    }
  }

  private importStateIntoSqlite(db: DatabaseSync, source: StoreData): void {
    db.exec('BEGIN IMMEDIATE');
    try {
      const setSetting = db.prepare(
        'INSERT INTO app_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value',
      );
      if (source.adminPasswordHash) {
        setSetting.run('adminPasswordHash', source.adminPasswordHash);
      }
      if (source.adminClaimedAt) {
        setSetting.run('adminClaimedAt', source.adminClaimedAt);
      }
      setSetting.run('walletAddress', source.walletAddress || getDefaultWallet());
      setSetting.run('legacy_json_migrated_at', new Date().toISOString());

      const insertOrder = db.prepare(
        'INSERT OR REPLACE INTO orders (id, hostname, status, txid, created, sort_index, data) VALUES (?, ?, ?, ?, ?, ?, ?)',
      );
      const insertTx = db.prepare(
        'INSERT OR IGNORE INTO used_txids (txid, kind, order_id, target_id, recorded_at) VALUES (?, ?, ?, ?, ?)',
      );

      source.orders.forEach((order, idx) => {
        insertOrder.run(
          order.id,
          order.hostname,
          order.status,
          order.txid || '',
          order.created,
          idx,
          JSON.stringify(order),
        );
        if (order.txid) {
          insertTx.run(order.txid.toLowerCase(), 'order', order.id, order.id, order.txSubmittedAt || order.created);
        }
        for (const rem of order.remediations || []) {
          if (rem.txid) {
            insertTx.run(rem.txid.toLowerCase(), 'remediation', order.id, rem.id, rem.requestedAt);
          }
        }
      });

      const insertAudit = db.prepare(
        'INSERT OR IGNORE INTO audit_log (id, timestamp, actor, action, order_id, detail) VALUES (?, ?, ?, ?, ?, ?)',
      );
      // Store oldest-first in SQLite so DESC reads preserve newest-first
      for (let i = source.auditLog.length - 1; i >= 0; i -= 1) {
        const ev = source.auditLog[i];
        insertAudit.run(ev.id, ev.timestamp, ev.actor, ev.action, ev.orderId, ev.detail);
      }

      const insertNotif = db.prepare(
        'INSERT OR IGNORE INTO notifications (id, created_at, recipient_email, order_id, event, delivery_state, note) VALUES (?, ?, ?, ?, ?, ?, ?)',
      );
      for (let i = source.notifications.length - 1; i >= 0; i -= 1) {
        const n = source.notifications[i];
        insertNotif.run(n.id, n.createdAt, n.recipientEmail, n.orderId, n.event, n.deliveryState, n.note);
      }

      db.exec('COMMIT');
    } catch (err) {
      try {
        db.exec('ROLLBACK');
      } catch {
        // Ignore rollback failure
      }
      throw err;
    }
  }

  private readStateFromSqlite(db: DatabaseSync): StoreData {
    const settingsRows = db.prepare('SELECT key, value FROM app_settings').all() as Array<{
      key: string;
      value: string;
    }>;
    const settings = new Map<string, string>(settingsRows.map((r) => [r.key, r.value]));

    const walletRaw = settings.get('walletAddress');
    const walletAddress =
      walletRaw && validateTronAddress(walletRaw) ? walletRaw : getDefaultWallet();

    const orderRows = db
      .prepare('SELECT data FROM orders ORDER BY sort_index ASC, created DESC')
      .all() as Array<{ data: string }>;

    const orders: OrderRecord[] = orderRows.map((r) => {
      const parsed = JSON.parse(r.data) as Partial<OrderRecord>;
      if (!parsed || typeof parsed !== 'object' || typeof parsed.id !== 'string') {
        throw new Error('Corrupted order payload inside SQLite database.');
      }
      return normalizeOrderRecord(parsed);
    });

    const auditRows = db
      .prepare('SELECT id, timestamp, actor, action, order_id, detail FROM audit_log ORDER BY seq DESC LIMIT 500')
      .all() as Array<{
      id: string;
      timestamp: string;
      actor: AuditEvent['actor'];
      action: string;
      order_id: string | null;
      detail: string;
    }>;

    const notifRows = db
      .prepare(
        'SELECT id, created_at, recipient_email, order_id, event, delivery_state, note FROM notifications ORDER BY seq DESC LIMIT 500',
      )
      .all() as Array<{
      id: string;
      created_at: string;
      recipient_email: string;
      order_id: string;
      event: NotificationOutboxItem['event'];
      delivery_state: NotificationOutboxItem['deliveryState'];
      note: string;
    }>;

    const allowlistRows = db
      .prepare(
        'SELECT id, kind, value, label, verified_ownership, testing_authorized, allow_safe_active, active, expires_at, created_at FROM scope_allowlist ORDER BY created_at DESC',
      )
      .all() as Array<{
      id: string;
      kind: ScopeAllowlistEntry['kind'];
      value: string;
      label: string;
      verified_ownership: number;
      testing_authorized: number;
      allow_safe_active: number;
      active: number;
      expires_at: string | null;
      created_at: string;
    }>;

    return {
      adminPasswordHash: settings.get('adminPasswordHash') || null,
      adminClaimedAt: settings.get('adminClaimedAt') || null,
      walletAddress,
      allowlist: allowlistRows.map((a) => ({
        id: a.id,
        kind: a.kind,
        value: a.value,
        label: a.label,
        verifiedOwnership: Boolean(a.verified_ownership),
        testingAuthorized: Boolean(a.testing_authorized),
        allowSafeActiveChecks: Boolean(a.allow_safe_active),
        active: Boolean(a.active),
        expiresAt: a.expires_at,
        createdAt: a.created_at,
      })),
      orders,
      auditLog: auditRows.map((a) => ({
        id: a.id,
        timestamp: a.timestamp,
        actor: a.actor,
        action: a.action,
        orderId: a.order_id,
        detail: a.detail,
      })),
      notifications: notifRows.map((n) => ({
        id: n.id,
        createdAt: n.created_at,
        recipientEmail: n.recipient_email,
        orderId: n.order_id,
        event: n.event,
        deliveryState: n.delivery_state,
        note: n.note,
      })),
    };
  }

  private initialize(): StoreData {
    // 1. Fail-closed check if an existing legacy JSON store path is present & corrupted
    let legacyData: StoreData | null = null;
    if (this.legacyJsonPath && fs.existsSync(this.legacyJsonPath)) {
      const legacyCheck = this.parseLegacyJsonFile(this.legacyJsonPath);
      if (!legacyCheck.ok) {
        this.corrupted = true;
        this.corruptionError = legacyCheck.error;
        return this.createDefaultState();
      }
      legacyData = legacyCheck.data;
    }

    // 2. Ensure parent directory exists and open SQLite database
    const sqliteExistsBefore = fs.existsSync(this.sqlitePath);
    if (sqliteExistsBefore) {
      try {
        const st = fs.statSync(this.sqlitePath);
        if (st.size === 0) {
          this.corrupted = true;
          this.corruptionError = 'Existing SQLite database file is empty or truncated.';
          return this.createDefaultState();
        }
      } catch (err) {
        this.corrupted = true;
        this.corruptionError = err instanceof Error ? err.message : 'Unable to stat SQLite database.';
        return this.createDefaultState();
      }
    } else {
      fs.mkdirSync(path.dirname(this.sqlitePath), { recursive: true, mode: 0o700 });
    }

    try {
      const db = new DatabaseSync(this.sqlitePath);
      db.exec('PRAGMA busy_timeout = 5000');
      db.exec('PRAGMA foreign_keys = ON');

      if (sqliteExistsBefore) {
        const integrity = db.prepare('PRAGMA integrity_check').get() as { integrity_check?: string } | undefined;
        if (!integrity || integrity.integrity_check !== 'ok') {
          db.close();
          this.corrupted = true;
          this.corruptionError = `SQLite integrity check failed: ${integrity?.integrity_check || 'unknown'}`;
          return this.createDefaultState();
        }
      }

      db.exec('PRAGMA journal_mode = WAL');
      db.exec('PRAGMA synchronous = NORMAL');
      this.runMigrations(db);
      this.db = db;

      try {
        fs.chmodSync(this.sqlitePath, 0o600);
      } catch {
        // Best-effort permissions on platforms where chmod is restricted
      }

      const migratedRow = db
        .prepare("SELECT value FROM app_settings WHERE key = 'legacy_json_migrated_at'")
        .get() as { value?: string } | undefined;
      const existingOrderCountRow = db.prepare('SELECT COUNT(*) AS cnt FROM orders').get() as { cnt: number };

      if (legacyData && !migratedRow && existingOrderCountRow.cnt === 0) {
        this.importStateIntoSqlite(db, legacyData);
      } else {
        const walletExists = db
          .prepare("SELECT value FROM app_settings WHERE key = 'walletAddress'")
          .get() as { value?: string } | undefined;
        if (!walletExists) {
          db.prepare('INSERT OR IGNORE INTO app_settings (key, value) VALUES (?, ?)').run(
            'walletAddress',
            getDefaultWallet(),
          );
        }
      }

      return this.readStateFromSqlite(db);
    } catch (err) {
      this.corrupted = true;
      this.corruptionError = err instanceof Error ? err.message : 'SQLite database is corrupted or unreadable.';
      if (this.db) {
        try {
          this.db.close();
        } catch {
          // Ignore close error
        }
        this.db = null;
      }
      return this.createDefaultState();
    }
  }

  public checkIntegrity(): { ok: boolean; detail: string } {
    if (this.corrupted || !this.db || this.closed) {
      return { ok: false, detail: this.corruptionError || 'Database unavailable' };
    }
    try {
      const row = this.db.prepare('PRAGMA quick_check').get() as { quick_check?: string } | undefined;
      const ok = row?.quick_check === 'ok';
      return { ok, detail: ok ? 'SQLite WAL store healthy' : `Integrity check: ${row?.quick_check}` };
    } catch (err) {
      return { ok: false, detail: err instanceof Error ? err.message : 'SQLite check failed' };
    }
  }

  public claimAdminOnce(passwordHash: string, claimedAt: string): boolean {
    if (this.corrupted || !this.db) {
      throw new Error(`Refusing to write to corrupted store (${this.corruptionError || 'corrupted state'}).`);
    }
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const existing = this.db
        .prepare("SELECT value FROM app_settings WHERE key = 'adminPasswordHash'")
        .get() as { value?: string } | undefined;
      if (existing && existing.value) {
        this.db.exec('ROLLBACK');
        return false;
      }
      const upsert = this.db.prepare(
        'INSERT INTO app_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value',
      );
      upsert.run('adminPasswordHash', passwordHash);
      upsert.run('adminClaimedAt', claimedAt);
      this.state.adminPasswordHash = passwordHash;
      this.state.adminClaimedAt = claimedAt;
      this.db.exec('COMMIT');
      return true;
    } catch (err) {
      try {
        this.db.exec('ROLLBACK');
      } catch {
        // Ignore rollback failure
      }
      throw err;
    }
  }

  public registerTxidAtomic(
    txid: string,
    kind: 'order' | 'remediation',
    orderId: string,
    targetId: string,
  ): boolean {
    if (this.corrupted || !this.db) {
      throw new Error('Database store is unavailable.');
    }
    const clean = txid.trim().toLowerCase();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const existing = this.db
        .prepare('SELECT txid, order_id, target_id FROM used_txids WHERE txid = ?')
        .get(clean) as { txid: string; order_id: string; target_id: string } | undefined;

      if (existing) {
        this.db.exec('ROLLBACK');
        return false;
      }

      this.db
        .prepare('INSERT INTO used_txids (txid, kind, order_id, target_id, recorded_at) VALUES (?, ?, ?, ?, ?)')
        .run(clean, kind, orderId, targetId, new Date().toISOString());
      this.db.exec('COMMIT');
      return true;
    } catch {
      try {
        this.db.exec('ROLLBACK');
      } catch {
        // Ignore rollback failure
      }
      return false;
    }
  }

  public isTxidRecorded(txid: string): boolean {
    if (this.corrupted || !this.db) return false;
    const row = this.db.prepare('SELECT 1 FROM used_txids WHERE txid = ?').get(txid.trim().toLowerCase());
    return Boolean(row);
  }

  public recordRevokedToken(jti: string, expiresAt: number): void {
    if (this.corrupted || !this.db || this.closed) return;
    const now = Date.now();
    this.db.prepare('DELETE FROM revoked_tokens WHERE expires_at <= ?').run(now);
    this.db
      .prepare('INSERT OR REPLACE INTO revoked_tokens (jti, expires_at) VALUES (?, ?)')
      .run(jti, expiresAt);
  }

  public isTokenRevoked(jti: string, now: number): boolean {
    if (this.corrupted || !this.db || this.closed) return false;
    const row = this.db
      .prepare('SELECT expires_at FROM revoked_tokens WHERE jti = ?')
      .get(jti) as { expires_at: number } | undefined;
    if (!row) return false;
    if (row.expires_at <= now) {
      this.db.prepare('DELETE FROM revoked_tokens WHERE jti = ?').run(jti);
      return false;
    }
    return true;
  }

  private persist(): void {
    if (this.corrupted || !this.db || this.closed) {
      throw new Error(
        `Refusing to overwrite corrupted store file (${this.corruptionError || 'corrupted state'}).`,
      );
    }

    this.db.exec('BEGIN IMMEDIATE');
    try {
      const setSetting = this.db.prepare(
        'INSERT INTO app_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value',
      );
      if (this.state.adminPasswordHash) {
        setSetting.run('adminPasswordHash', this.state.adminPasswordHash);
      }
      if (this.state.adminClaimedAt) {
        setSetting.run('adminClaimedAt', this.state.adminClaimedAt);
      }
      setSetting.run('walletAddress', this.state.walletAddress || getDefaultWallet());

      const currentOrderIds = new Set<string>();
      const upsertOrder = this.db.prepare(`
        INSERT INTO orders (id, hostname, status, txid, created, sort_index, data)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          hostname = excluded.hostname,
          status = excluded.status,
          txid = excluded.txid,
          created = excluded.created,
          sort_index = excluded.sort_index,
          data = excluded.data
      `);
      const insertTx = this.db.prepare(
        'INSERT OR IGNORE INTO used_txids (txid, kind, order_id, target_id, recorded_at) VALUES (?, ?, ?, ?, ?)',
      );

      this.state.orders.forEach((order, idx) => {
        currentOrderIds.add(order.id);
        upsertOrder.run(
          order.id,
          order.hostname,
          order.status,
          order.txid || '',
          order.created,
          idx,
          JSON.stringify(order),
        );
        if (order.txid) {
          insertTx.run(order.txid.toLowerCase(), 'order', order.id, order.id, order.txSubmittedAt || order.created);
        }
        for (const rem of order.remediations || []) {
          if (rem.txid) {
            insertTx.run(rem.txid.toLowerCase(), 'remediation', order.id, rem.id, rem.requestedAt);
          }
        }
      });

      const dbOrderIds = this.db.prepare('SELECT id FROM orders').all() as Array<{ id: string }>;
      const delOrder = this.db.prepare('DELETE FROM orders WHERE id = ?');
      for (const row of dbOrderIds) {
        if (!currentOrderIds.has(row.id)) {
          delOrder.run(row.id);
        }
      }

      const insertAudit = this.db.prepare(
        'INSERT OR IGNORE INTO audit_log (id, timestamp, actor, action, order_id, detail) VALUES (?, ?, ?, ?, ?, ?)',
      );
      for (let i = this.state.auditLog.length - 1; i >= 0; i -= 1) {
        const ev = this.state.auditLog[i];
        insertAudit.run(ev.id, ev.timestamp, ev.actor, ev.action, ev.orderId, ev.detail);
      }

      const upsertNotif = this.db.prepare(`
        INSERT INTO notifications (id, created_at, recipient_email, order_id, event, delivery_state, note)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          delivery_state = excluded.delivery_state,
          note = excluded.note
      `);
      for (let i = this.state.notifications.length - 1; i >= 0; i -= 1) {
        const n = this.state.notifications[i];
        upsertNotif.run(n.id, n.createdAt, n.recipientEmail, n.orderId, n.event, n.deliveryState, n.note);
      }

      const currentAllowIds = new Set<string>();
      const upsertAllow = this.db.prepare(`
        INSERT INTO scope_allowlist (
          id, kind, value, label, verified_ownership, testing_authorized, allow_safe_active, active, expires_at, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          kind = excluded.kind,
          value = excluded.value,
          label = excluded.label,
          verified_ownership = excluded.verified_ownership,
          testing_authorized = excluded.testing_authorized,
          allow_safe_active = excluded.allow_safe_active,
          active = excluded.active,
          expires_at = excluded.expires_at
      `);
      for (const entry of this.state.allowlist) {
        currentAllowIds.add(entry.id);
        upsertAllow.run(
          entry.id,
          entry.kind,
          entry.value,
          entry.label,
          entry.verifiedOwnership ? 1 : 0,
          entry.testingAuthorized ? 1 : 0,
          entry.allowSafeActiveChecks ? 1 : 0,
          entry.active ? 1 : 0,
          entry.expiresAt,
          entry.createdAt,
        );
      }
      const dbAllowIds = this.db.prepare('SELECT id FROM scope_allowlist').all() as Array<{ id: string }>;
      const delAllow = this.db.prepare('DELETE FROM scope_allowlist WHERE id = ?');
      for (const row of dbAllowIds) {
        if (!currentAllowIds.has(row.id)) {
          delAllow.run(row.id);
        }
      }

      this.db.exec('COMMIT');
    } catch (err) {
      try {
        this.db.exec('ROLLBACK');
      } catch {
        // Ignore rollback failure
      }
      throw err;
    }
  }

  public ensureOrderAllowlistEntry(order: OrderRecord): void {
    if (this.corrupted) return;
    const cleanHost = order.hostname.trim().toLowerCase();
    const existing = this.state.allowlist.find(
      (e) => e.kind === 'domain' && e.value.toLowerCase() === cleanHost,
    );
    if (existing) {
      existing.verifiedOwnership = order.ownershipVerified;
      existing.testingAuthorized = order.testingAuthorized;
      existing.allowSafeActiveChecks = existing.allowSafeActiveChecks || order.allowSafeActiveChecks;
      existing.active = true;
      return;
    }
    this.state.allowlist.unshift({
      id: `ALW-${order.id}`,
      kind: 'domain',
      value: cleanHost,
      label: `Order ${order.id} verified scope`,
      verifiedOwnership: order.ownershipVerified,
      testingAuthorized: order.testingAuthorized,
      allowSafeActiveChecks: order.allowSafeActiveChecks,
      active: true,
      expiresAt: null,
      createdAt: new Date().toISOString(),
    });
  }

  public getState(): StoreData {
    return this.state;
  }

  public reloadFromDb(): StoreData {
    if (this.corrupted || !this.db || this.closed) {
      return this.state;
    }
    this.state = this.readStateFromSqlite(this.db);
    return this.state;
  }

  public save(): void {
    this.persist();
  }

  public addAudit(actor: AuditEvent['actor'], action: string, orderId: string | null, detail: string): void {
    if (this.corrupted) return;
    this.state.auditLog.unshift({
      id: `AUD-${Date.now().toString(36).toUpperCase()}-${Math.random().toString(36).slice(2, 6).toUpperCase()}`,
      timestamp: new Date().toISOString(),
      actor,
      action,
      orderId,
      detail,
    });
    if (this.state.auditLog.length > 500) {
      this.state.auditLog.length = 500;
    }
  }

  public queueNotification(
    recipientEmail: string,
    orderId: string,
    event: NotificationOutboxItem['event'],
    note: string,
  ): NotificationOutboxItem | null {
    if (this.corrupted) return null;
    const item: NotificationOutboxItem = {
      id: `NTF-${Date.now().toString(36).toUpperCase()}-${Math.random().toString(36).slice(2, 6).toUpperCase()}`,
      createdAt: new Date().toISOString(),
      recipientEmail,
      orderId,
      event,
      deliveryState: 'queued_no_mail_provider',
      note,
    };
    this.state.notifications.unshift(item);
    if (this.state.notifications.length > 500) {
      this.state.notifications.length = 500;
    }
    return item;
  }

  public close(): void {
    if (this.db && !this.closed) {
      this.closed = true;
      try {
        this.db.close();
      } catch {
        // Ignore close errors
      }
    }
  }
}
