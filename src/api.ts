import type {
  AdminDashboardResponse,
  AdminStatusResponse,
  AssessmentMode,
  LabAppId,
  LabPostureProfile,
  LabRetestResponse,
  LabScanResponse,
  LabTargetDescriptor,
  OrderView,
  PublicConfig,
  ScopeAllowlistEntry,
  SecurityReport,
} from './types';

export class ApiError extends Error {
  public readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

async function parseJson<T>(response: Response): Promise<T> {
  const data = (await response.json().catch(() => ({}))) as T & { error?: string };
  if (!response.ok) {
    throw new ApiError(data.error || `Request failed (${response.status})`, response.status);
  }
  return data;
}

export async function fetchPublicConfig(): Promise<PublicConfig> {
  const res = await fetch('/api/config');
  return parseJson<PublicConfig>(res);
}

export async function createOrder(input: {
  url: string;
  email: string;
  name: string;
  authorization: string;
  consent: boolean;
  assessmentMode?: AssessmentMode;
}): Promise<{ order: OrderView; clientToken: string; walletAddress: string }> {
  const res = await fetch('/api/orders', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(input),
  });
  return parseJson(res);
}

export async function fetchOrderWithToken(
  orderId: string,
  clientToken: string,
): Promise<{ order: OrderView }> {
  const res = await fetch(`/api/orders/${encodeURIComponent(orderId)}`, {
    headers: { 'X-Order-Token': clientToken },
  });
  return parseJson(res);
}

export async function checkOrderOwnership(
  orderId: string,
  auth: { adminToken?: string; clientToken?: string },
): Promise<{ verified: boolean; method: string; detail: string; order: OrderView }> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (auth.adminToken) headers.Authorization = `Bearer ${auth.adminToken}`;
  else if (auth.clientToken) headers['X-Order-Token'] = auth.clientToken;
  const res = await fetch(`/api/orders/${encodeURIComponent(orderId)}/check-ownership`, {
    method: 'POST',
    headers,
    body: JSON.stringify({}),
  });
  return parseJson(res);
}

export async function submitOrderTxid(
  orderId: string,
  clientToken: string,
  txid: string,
): Promise<{ order: OrderView; auditAutoResult?: { triggered: boolean; ok?: boolean; error?: string } }> {
  const res = await fetch(`/api/orders/${encodeURIComponent(orderId)}/txid`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Order-Token': clientToken,
    },
    body: JSON.stringify({ txid }),
  });
  return parseJson(res);
}

export async function requestRemediationService(
  orderId: string,
  clientToken: string,
  packageId: 'headers_tls' | 'full_hardening',
  notes: string,
): Promise<{ order: OrderView }> {
  const res = await fetch(`/api/orders/${encodeURIComponent(orderId)}/remediation/request`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Order-Token': clientToken,
    },
    body: JSON.stringify({ packageId, notes }),
  });
  return parseJson(res);
}

export async function submitRemediationTxid(
  orderId: string,
  clientToken: string,
  txid: string,
): Promise<{ order: OrderView }> {
  const res = await fetch(`/api/orders/${encodeURIComponent(orderId)}/remediation/txid`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Order-Token': clientToken,
    },
    body: JSON.stringify({ txid }),
  });
  return parseJson(res);
}

export async function runAuthorizedRetest(
  orderId: string,
  auth: { adminToken?: string; clientToken?: string },
): Promise<{ order: OrderView }> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (auth.adminToken) headers.Authorization = `Bearer ${auth.adminToken}`;
  else if (auth.clientToken) headers['X-Order-Token'] = auth.clientToken;
  const res = await fetch(`/api/orders/${encodeURIComponent(orderId)}/retest`, {
    method: 'POST',
    headers,
    body: JSON.stringify({}),
  });
  return parseJson(res);
}

export async function downloadAuthorizedReport(
  orderId: string,
  auth: { adminToken?: string; clientToken?: string },
): Promise<void> {
  const headers: Record<string, string> = {};
  if (auth.adminToken) {
    headers.Authorization = `Bearer ${auth.adminToken}`;
  } else if (auth.clientToken) {
    headers['X-Order-Token'] = auth.clientToken;
  }

  const res = await fetch(`/api/orders/${encodeURIComponent(orderId)}/report/download`, {
    headers,
  });
  if (!res.ok) {
    const err = (await res.json().catch(() => ({}))) as { error?: string };
    throw new ApiError(err.error || 'Unable to download report.', res.status);
  }
  const text = await res.text();
  const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = `${orderId.replace(/[^A-Z0-9-]/gi, '')}-security-review.txt`;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

export async function fetchAdminStatus(adminToken: string | null): Promise<AdminStatusResponse> {
  const headers: Record<string, string> = {};
  if (adminToken) {
    headers.Authorization = `Bearer ${adminToken}`;
  }
  const res = await fetch('/api/admin/status', { headers });
  return parseJson(res);
}

export async function claimAdminAccess(
  password: string,
  claimToken = '',
): Promise<{ token: string; expiresAt: string }> {
  const res = await fetch('/api/admin/claim', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password, ...(claimToken ? { claimToken } : {}) }),
  });
  return parseJson(res);
}

export async function loginAdmin(password: string): Promise<{ token: string; expiresAt: string }> {
  const res = await fetch('/api/admin/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password }),
  });
  return parseJson(res);
}

export async function logoutAdmin(adminToken: string): Promise<{ ok: boolean }> {
  const res = await fetch('/api/admin/logout', {
    method: 'POST',
    headers: { Authorization: `Bearer ${adminToken}` },
  });
  return parseJson(res);
}

export async function fetchAdminDashboard(adminToken: string): Promise<AdminDashboardResponse> {
  const res = await fetch('/api/admin/orders', {
    headers: { Authorization: `Bearer ${adminToken}` },
  });
  return parseJson(res);
}

export async function createAdminOrder(
  adminToken: string,
  input: {
    url: string;
    email: string;
    name: string;
    authorization: string;
    ownershipVerified: boolean;
    testingAuthorized: boolean;
    allowSafeActiveChecks?: boolean;
    assessmentMode?: AssessmentMode;
  },
): Promise<{ order: OrderView; clientToken: string }> {
  const res = await fetch('/api/admin/orders', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${adminToken}`,
    },
    body: JSON.stringify(input),
  });
  return parseJson(res);
}

export async function verifyOrderAuthorization(
  adminToken: string,
  orderId: string,
  notes: string,
  confirmOwnership = false,
  allowSafeActiveChecks?: boolean,
): Promise<{ order: OrderView }> {
  const res = await fetch(`/api/admin/orders/${encodeURIComponent(orderId)}/verify-authorization`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${adminToken}`,
    },
    body: JSON.stringify({
      notes,
      confirmOwnership,
      ...(typeof allowSafeActiveChecks === 'boolean' ? { allowSafeActiveChecks } : {}),
    }),
  });
  return parseJson(res);
}

export async function verifyOrderTxidOnChain(
  adminToken: string,
  orderId: string,
): Promise<{
  verificationStatus: string;
  detail: string;
  order: OrderView;
  auditAutoResult?: { triggered: boolean; ok?: boolean; error?: string };
}> {
  const res = await fetch(`/api/admin/orders/${encodeURIComponent(orderId)}/verify-txid`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${adminToken}`,
    },
    body: JSON.stringify({}),
  });
  return parseJson(res);
}

export async function confirmOrderPayment(
  adminToken: string,
  orderId: string,
): Promise<{
  order: OrderView;
  auditAutoResult?: { triggered: boolean; ok?: boolean; error?: string };
}> {
  const res = await fetch(`/api/admin/orders/${encodeURIComponent(orderId)}/confirm-payment`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${adminToken}`,
    },
    body: JSON.stringify({}),
  });
  return parseJson(res);
}

export async function rejectOrderPayment(
  adminToken: string,
  orderId: string,
  reason: string,
): Promise<{ order: OrderView }> {
  const res = await fetch(`/api/admin/orders/${encodeURIComponent(orderId)}/reject-payment`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${adminToken}`,
    },
    body: JSON.stringify({ reason }),
  });
  return parseJson(res);
}

export async function prepareOrderReport(
  adminToken: string,
  orderId: string,
  summary: string,
  reportLink = '',
): Promise<{ order: OrderView }> {
  const res = await fetch(`/api/admin/orders/${encodeURIComponent(orderId)}/report`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${adminToken}`,
    },
    body: JSON.stringify({ summary, reportLink }),
  });
  return parseJson(res);
}

export async function verifyRemediationTxidOnChain(
  adminToken: string,
  orderId: string,
): Promise<{ verificationStatus: string; detail: string; order: OrderView }> {
  const res = await fetch(
    `/api/admin/orders/${encodeURIComponent(orderId)}/remediation/verify-txid`,
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({}),
    },
  );
  return parseJson(res);
}

export async function confirmRemediationPayment(
  adminToken: string,
  orderId: string,
): Promise<{ order: OrderView }> {
  const res = await fetch(
    `/api/admin/orders/${encodeURIComponent(orderId)}/remediation/confirm-payment`,
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({}),
    },
  );
  return parseJson(res);
}

export async function rejectRemediationPayment(
  adminToken: string,
  orderId: string,
  reason: string,
): Promise<{ order: OrderView }> {
  const res = await fetch(
    `/api/admin/orders/${encodeURIComponent(orderId)}/remediation/reject-payment`,
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({ reason }),
    },
  );
  return parseJson(res);
}

export async function completeRemediationWork(
  adminToken: string,
  orderId: string,
  completionSummary: string,
): Promise<{ order: OrderView }> {
  const res = await fetch(`/api/admin/orders/${encodeURIComponent(orderId)}/remediation/complete`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${adminToken}`,
    },
    body: JSON.stringify({ completionSummary }),
  });
  return parseJson(res);
}

export async function updateAdminWallet(
  adminToken: string,
  walletAddress: string,
): Promise<{ walletAddress: string }> {
  const res = await fetch('/api/admin/settings/wallet', {
    method: 'PUT',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${adminToken}`,
    },
    body: JSON.stringify({ walletAddress }),
  });
  return parseJson(res);
}

export async function downloadAdminProjectZip(adminToken: string): Promise<void> {
  const res = await fetch('/api/admin/export-project.zip', {
    headers: { Authorization: `Bearer ${adminToken}` },
  });
  if (!res.ok) {
    const err = (await res.json().catch(() => ({}))) as { error?: string };
    throw new ApiError(err.error || 'Unable to export project ZIP.', res.status);
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = 'WhiteHat-Agency-RedTime-Fixed.zip';
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

export async function fetchAllowlist(
  adminToken: string,
): Promise<{ allowlist: ScopeAllowlistEntry[] }> {
  const res = await fetch('/api/admin/allowlist', {
    headers: { Authorization: `Bearer ${adminToken}` },
  });
  return parseJson(res);
}

export async function createAllowlistEntry(
  adminToken: string,
  input: {
    kind: 'domain' | 'ipv4' | 'ipv6' | 'cidr';
    value: string;
    label: string;
    verifiedOwnership?: boolean;
    testingAuthorized?: boolean;
    allowSafeActiveChecks: boolean;
    expiresAt?: string;
  },
): Promise<{ entry: ScopeAllowlistEntry; allowlist: ScopeAllowlistEntry[] }> {
  const res = await fetch('/api/admin/allowlist', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${adminToken}`,
    },
    body: JSON.stringify(input),
  });
  return parseJson(res);
}

export async function updateAllowlistEntry(
  adminToken: string,
  entryId: string,
  patch: Partial<{
    active: boolean;
    allowSafeActiveChecks: boolean;
    testingAuthorized: boolean;
    verifiedOwnership: boolean;
  }>,
): Promise<{ entry: ScopeAllowlistEntry; allowlist: ScopeAllowlistEntry[] }> {
  const res = await fetch(`/api/admin/allowlist/${encodeURIComponent(entryId)}`, {
    method: 'PATCH',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${adminToken}`,
    },
    body: JSON.stringify(patch),
  });
  return parseJson(res);
}

export async function deleteAllowlistEntry(
  adminToken: string,
  entryId: string,
): Promise<{ ok: boolean; allowlist: ScopeAllowlistEntry[] }> {
  const res = await fetch(`/api/admin/allowlist/${encodeURIComponent(entryId)}`, {
    method: 'DELETE',
    headers: { Authorization: `Bearer ${adminToken}` },
  });
  return parseJson(res);
}

export async function fetchLabTargets(
  adminToken: string,
): Promise<{ targets: LabTargetDescriptor[] }> {
  const res = await fetch('/api/admin/lab', {
    headers: { Authorization: `Bearer ${adminToken}` },
  });
  return parseJson(res);
}

export async function startLabTarget(
  adminToken: string,
  targetId: LabAppId,
  profile?: LabPostureProfile,
): Promise<{ target: LabTargetDescriptor; targets: LabTargetDescriptor[] }> {
  const res = await fetch('/api/admin/lab/start', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${adminToken}`,
    },
    body: JSON.stringify({ targetId, ...(profile ? { profile } : {}) }),
  });
  return parseJson(res);
}

export async function stopLabTarget(
  adminToken: string,
  targetId: LabAppId,
): Promise<{ ok: boolean; targets: LabTargetDescriptor[] }> {
  const res = await fetch('/api/admin/lab/stop', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${adminToken}`,
    },
    body: JSON.stringify({ targetId }),
  });
  return parseJson(res);
}

export async function setLabTargetProfile(
  adminToken: string,
  targetId: LabAppId,
  profile: LabPostureProfile,
): Promise<{ target: LabTargetDescriptor; targets: LabTargetDescriptor[] }> {
  const res = await fetch('/api/admin/lab/profile', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${adminToken}`,
    },
    body: JSON.stringify({ targetId, profile }),
  });
  return parseJson(res);
}

export async function runLabScan(
  adminToken: string,
  targetId: LabAppId,
  mode: AssessmentMode = 'safe_active_validation',
): Promise<LabScanResponse> {
  const res = await fetch('/api/admin/lab/scan', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${adminToken}`,
    },
    body: JSON.stringify({ targetId, mode }),
  });
  return parseJson(res);
}

export async function runLabRetest(
  adminToken: string,
  targetId: LabAppId,
  previousReport: SecurityReport,
  mode?: AssessmentMode,
): Promise<LabRetestResponse> {
  const res = await fetch('/api/admin/lab/retest', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${adminToken}`,
    },
    body: JSON.stringify({ targetId, previousReport, ...(mode ? { mode } : {}) }),
  });
  return parseJson(res);
}
