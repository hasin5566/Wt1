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
  reportLink?: string;
  findings?: AuditFinding[];
  rejectedHallucinations?: string[];
  passedControls?: string[];
  items: ReportItem[];
}

export interface RemediationPackage {
  id: 'headers_tls' | 'full_hardening';
  label: string;
  amountUsd: number;
  description: string;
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

export interface PassiveTelemetryView {
  scannedAt: string;
  targetUrl: string;
  finalUrl: string;
  hostname: string;
  resolvedIp: string;
  httpRedirectsToHttps: boolean | null;
  statusCode: number;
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
  tls: {
    applicable: boolean;
    connected: boolean;
    authorized: boolean;
    protocol: string | null;
    daysRemaining: number | null;
  };
  dns: {
    hasSpf: boolean;
    hasDmarc: boolean;
    hasCaa: boolean;
    checkedDomain?: string;
  };
  zapIntegration?: {
    engine: 'builtin_zap_baseline_equivalent' | 'owasp_zap_cli';
    externalZapAvailable: boolean;
    externalZapAlertCount?: number;
    detail: string;
  };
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
  changesDetected?: boolean;
  verificationOutcome?: 'all_verified_fixed' | 'partially_fixed' | 'no_changes_detected';
  summary: string;
  findingResults?: RetestFindingResult[];
  resolvedFindings: string[];
  remainingFindings: string[];
  newFindings: string[];
  telemetry?: PassiveTelemetryView;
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

export type LabAppId = 'lab_webapp' | 'lab_api';
export type LabPostureProfile = 'vulnerable' | 'partial' | 'hardened';

export interface LabTargetDescriptor {
  id: LabAppId;
  name: string;
  description: string;
  running: boolean;
  port: number | null;
  url: string | null;
  profile: LabPostureProfile;
  sampleRoutes: string[];
  intentionalWeaknesses: string[];
}

export interface LabScanResponse {
  target: LabTargetDescriptor;
  telemetry: PassiveTelemetryView;
  activeValidation: ActiveValidationTelemetry | null;
  report: SecurityReport;
}

export interface LabRetestResponse {
  target: LabTargetDescriptor;
  telemetry: PassiveTelemetryView;
  activeValidation: ActiveValidationTelemetry | null;
  retest: RetestReport;
}

export interface OrderView {
  id: string;
  url: string;
  hostname: string;
  email: string;
  name: string;
  authorization: string;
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
  assessmentMode?: AssessmentMode;
  allowSafeActiveChecks?: boolean;
  amount: number;
  txid: string;
  txSubmittedAt: string | null;
  status: OrderStatus;
  rejectionReason: string;
  created: string;
  paidAt: string | null;
  verificationMethod?: PaymentVerificationMethod;
  paymentVerification?: PaymentVerificationRecord | null;
  telemetry?: PassiveTelemetryView | null;
  activeValidation?: ActiveValidationTelemetry | null;
  auditError: string;
  report: SecurityReport | null;
  remediation: RemediationRecord | null;
  remediations?: RemediationRecord[];
  retest: RetestReport | null;
}

export interface SessionOrderEntry {
  order: OrderView;
  clientToken: string;
}

export interface PublicConfig {
  priceUsd: number;
  walletAddress: string;
  paymentNetwork: string;
  mailConfigured: boolean;
  blockchainAutoVerify: boolean;
  tronNetwork?: string;
  geminiConfigured: boolean;
  remediationPackages: RemediationPackage[];
}

export interface AdminStatusResponse {
  authMode: 'env' | 'claimed' | 'unclaimed' | 'locked_corrupted';
  authenticated: boolean;
  corrupted?: boolean;
  claimTokenRequired?: boolean;
}

export interface AuditEventView {
  id: string;
  timestamp: string;
  actor: 'client' | 'admin' | 'system';
  action: string;
  orderId: string | null;
  detail: string;
}

export interface NotificationEventView {
  id: string;
  createdAt: string;
  recipientEmail: string;
  orderId: string;
  event: string;
  deliveryState: string;
  note: string;
}

export interface AdminDashboardResponse {
  orders: OrderView[];
  walletAddress: string;
  stats: {
    totalOrders: number;
    confirmedPayments: number;
    verifiedAuthorizations: number;
    revenueUsd: number;
  };
  auditLog: AuditEventView[];
  notifications: NotificationEventView[];
}
