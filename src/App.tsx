import { useCallback, useEffect, useState, type FormEvent } from 'react';
import {
  Archive,
  Check,
  Copy,
  Download,
  ExternalLink,
  FlaskConical,
  Lock,
  Play,
  Plus,
  RefreshCw,
  ShieldCheck,
  Square,
  Trash2,
} from 'lucide-react';
import {
  ApiError,
  checkOrderOwnership,
  claimAdminAccess,
  completeRemediationWork,
  confirmOrderPayment,
  confirmRemediationPayment,
  createAdminOrder,
  createAllowlistEntry,
  createOrder,
  deleteAllowlistEntry,
  downloadAdminProjectZip,
  downloadAuthorizedReport,
  fetchAdminDashboard,
  fetchAdminStatus,
  fetchAllowlist,
  fetchLabTargets,
  fetchOrderWithToken,
  fetchPublicConfig,
  loginAdmin,
  logoutAdmin,
  prepareOrderReport,
  rejectOrderPayment,
  rejectRemediationPayment,
  requestRemediationService,
  runAuthorizedRetest,
  runLabRetest,
  runLabScan,
  setLabTargetProfile,
  startLabTarget,
  stopLabTarget,
  submitOrderTxid,
  submitRemediationTxid,
  updateAdminWallet,
  updateAllowlistEntry,
  verifyOrderAuthorization,
  verifyOrderTxidOnChain,
  verifyRemediationTxidOnChain,
} from './api';
import type {
  AdminDashboardResponse,
  AdminStatusResponse,
  AssessmentMode,
  AuditFinding,
  LabAppId,
  LabPostureProfile,
  LabRetestResponse,
  LabScanResponse,
  LabTargetDescriptor,
  OrderStatus,
  OrderView,
  PublicConfig,
  RemediationStatus,
  ScopeAllowlistEntry,
  SessionOrderEntry,
} from './types';

type ActiveTab = 'client' | 'track' | 'admin';
type AdminSection = 'queue' | 'allowlist' | 'lab' | 'add' | 'audit' | 'notifications' | 'settings';

const STATUS_LABELS: Record<OrderStatus, { label: string; colorClass: string }> = {
  awaiting_payment: { label: 'Awaiting TXID submission', colorClass: 'text-amber-300' },
  payment_pending: { label: 'Payment verification pending', colorClass: 'text-sky-300' },
  payment_confirmed: { label: 'Payment confirmed', colorClass: 'text-emerald-300' },
  payment_rejected: { label: 'Payment rejected — action required', colorClass: 'text-red-400' },
  report_prepared: { label: 'AI audit report ready', colorClass: 'text-emerald-300' },
};

const REMEDIATION_STATUS_LABELS: Record<RemediationStatus, { label: string; colorClass: string }> = {
  awaiting_payment: { label: 'Awaiting remediation TXID', colorClass: 'text-amber-300' },
  payment_pending: { label: 'Remediation payment pending', colorClass: 'text-sky-300' },
  in_progress: { label: 'Paid — remediation in progress', colorClass: 'text-sky-300' },
  completed: {
    label: 'Remediation delivered — verification re-test pending',
    colorClass: 'text-amber-300',
  },
  rejected: { label: 'Remediation payment rejected', colorClass: 'text-red-400' },
};

const SEVERITY_STYLE: Record<AuditFinding['severity'], string> = {
  Critical: 'text-red-400 border-red-800/80 bg-red-950/40',
  High: 'text-orange-300 border-orange-800/80 bg-orange-950/30',
  Medium: 'text-amber-300 border-amber-800/80 bg-amber-950/30',
  Low: 'text-sky-300 border-sky-800/80 bg-sky-950/30',
  Info: 'text-zinc-300 border-zinc-700 bg-zinc-900',
};

function formatDate(iso: string | null): string {
  if (!iso) return '—';
  return new Date(iso).toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function normalizeHttpInput(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return '';
  if (!trimmed.includes(':') && !trimmed.startsWith('/')) {
    return `https://${trimmed}`;
  }
  return trimmed;
}

function isSafeHttpUrl(url: string | undefined): url is string {
  if (!url) return false;
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

export default function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>('client');
  const [config, setConfig] = useState<PublicConfig>({
    priceUsd: 15,
    walletAddress: 'TKesNbL4xpVjtAMsh5ZFVxsmreSKzinU2D',
    paymentNetwork: 'USDT (TRC20)',
    mailConfigured: false,
    blockchainAutoVerify: false,
    geminiConfigured: false,
    remediationPackages: [
      {
        id: 'headers_tls',
        label: 'TLS & Security Headers Hardening',
        amountUsd: 45,
        description: 'Configure HSTS, CSP, frame protections, cookie flags, and TLS redirect rules.',
      },
      {
        id: 'full_hardening',
        label: 'Full Security & DNS Remediation Pack',
        amountUsd: 95,
        description: 'Complete header, TLS, cookie, CORS, SPF/DMARC DNS, and configuration remediation.',
      },
    ],
  });
  const [banner, setBanner] = useState<{ kind: 'success' | 'error' | 'info'; message: string } | null>(null);
  const [copiedField, setCopiedField] = useState<string | null>(null);

  // Client order creation form state
  const [urlInput, setUrlInput] = useState('');
  const [emailInput, setEmailInput] = useState('');
  const [nameInput, setNameInput] = useState('');
  const [authInput, setAuthInput] = useState('');
  const [assessmentModeInput, setAssessmentModeInput] = useState<AssessmentMode>('passive_zap_baseline');
  const [consentChecked, setConsentChecked] = useState(false);
  const [submittingOrder, setSubmittingOrder] = useState(false);

  // Orders created in current tab session (held strictly in React memory)
  const [sessionOrders, setSessionOrders] = useState<SessionOrderEntry[]>([]);
  const [txDrafts, setTxDrafts] = useState<Record<string, string>>({});
  const [remTxDrafts, setRemTxDrafts] = useState<Record<string, string>>({});
  const [remPackageDraft, setRemPackageDraft] = useState<Record<string, 'headers_tls' | 'full_hardening'>>({});
  const [remNotesDraft, setRemNotesDraft] = useState<Record<string, string>>({});
  const [busyOrderId, setBusyOrderId] = useState<string | null>(null);

  // Track Order lookup state
  const [lookupId, setLookupId] = useState('');
  const [lookupToken, setLookupToken] = useState('');
  const [lookupResult, setLookupResult] = useState<SessionOrderEntry | null>(null);
  const [lookupBusy, setLookupBusy] = useState(false);

  // Admin state (Bearer token held strictly in React memory)
  const [adminToken, setAdminToken] = useState<string | null>(null);
  const [adminStatus, setAdminStatus] = useState<AdminStatusResponse | null>(null);
  const [adminPasswordInput, setAdminPasswordInput] = useState('');
  const [adminConfirmPasswordInput, setAdminConfirmPasswordInput] = useState('');
  const [adminClaimTokenInput, setAdminClaimTokenInput] = useState('');
  const [adminAuthBusy, setAdminAuthBusy] = useState(false);
  const [adminDashboard, setAdminDashboard] = useState<AdminDashboardResponse | null>(null);
  const [adminSection, setAdminSection] = useState<AdminSection>('queue');
  const [walletDraft, setWalletDraft] = useState('');
  const [authNotesDraft, setAuthNotesDraft] = useState<Record<string, string>>({});
  const [confirmOwnershipDraft, setConfirmOwnershipDraft] = useState<Record<string, boolean>>({});
  const [confirmActiveChecksDraft, setConfirmActiveChecksDraft] = useState<Record<string, boolean>>({});
  const [rejectReasonDraft, setRejectReasonDraft] = useState<Record<string, string>>({});
  const [reportSummaryDraft, setReportSummaryDraft] = useState<Record<string, string>>({});
  const [reportLinkDraft, setReportLinkDraft] = useState<Record<string, string>>({});
  const [remCompleteDraft, setRemCompleteDraft] = useState<Record<string, string>>({});
  const [activeAdminModal, setActiveAdminModal] = useState<{
    orderId: string;
    mode: 'verify' | 'reject' | 'report' | 'complete_rem';
  } | null>(null);

  // Scope Allowlist state
  const [allowlistEntries, setAllowlistEntries] = useState<ScopeAllowlistEntry[]>([]);
  const [allowlistKind, setAllowlistKind] = useState<'domain' | 'ipv4' | 'ipv6' | 'cidr'>('domain');
  const [allowlistValue, setAllowlistValue] = useState('');
  const [allowlistLabel, setAllowlistLabel] = useState('');
  const [allowlistActiveChecks, setAllowlistActiveChecks] = useState(false);
  const [allowlistBusy, setAllowlistBusy] = useState(false);

  // Dedicated Local Security Test Lab state
  const [labTargets, setLabTargets] = useState<LabTargetDescriptor[]>([]);
  const [labScanResults, setLabScanResults] = useState<Record<string, LabScanResponse>>({});
  const [labRetestResults, setLabRetestResults] = useState<Record<string, LabRetestResponse>>({});
  const [labModeDraft, setLabModeDraft] = useState<Record<string, AssessmentMode>>({});
  const [labBusyId, setLabBusyId] = useState<string | null>(null);

  // Admin direct add order / link state
  const [adminAddUrl, setAdminAddUrl] = useState('');
  const [adminAddEmail, setAdminAddEmail] = useState('');
  const [adminAddName, setAdminAddName] = useState('');
  const [adminAddAuth, setAdminAddAuth] = useState('');
  const [adminAddOwnership, setAdminAddOwnership] = useState(false);
  const [adminAddTesting, setAdminAddTesting] = useState(true);
  const [adminAddActiveChecks, setAdminAddActiveChecks] = useState(false);
  const [adminAddBusy, setAdminAddBusy] = useState(false);
  const [adminCreatedOrder, setAdminCreatedOrder] = useState<SessionOrderEntry | null>(null);

  const loadConfig = useCallback(async () => {
    try {
      const data = await fetchPublicConfig();
      setConfig(data);
      setWalletDraft(data.walletAddress);
    } catch (err) {
      setBanner({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Failed to load service configuration.',
      });
    }
  }, []);

  const refreshAdmin = useCallback(async (token: string | null) => {
    try {
      const status = await fetchAdminStatus(token);
      setAdminStatus(status);
      if (token && status.authenticated) {
        const [dash, alw, labRes] = await Promise.all([
          fetchAdminDashboard(token),
          fetchAllowlist(token),
          fetchLabTargets(token),
        ]);
        setAdminDashboard(dash);
        setWalletDraft(dash.walletAddress);
        setAllowlistEntries(alw.allowlist);
        setLabTargets(labRes.targets);
      } else if (token && !status.authenticated) {
        setAdminToken(null);
        setAdminDashboard(null);
      }
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setAdminToken(null);
        setAdminDashboard(null);
      }
      setBanner({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to check administrator session.',
      });
    }
  }, []);

  useEffect(() => {
    loadConfig();
  }, [loadConfig]);

  useEffect(() => {
    if (activeTab === 'admin') {
      refreshAdmin(adminToken);
    }
  }, [activeTab, adminToken, refreshAdmin]);

  function syncClientOrderUpdate(updatedOrder: OrderView) {
    setSessionOrders((prev) =>
      prev.map((entry) => (entry.order.id === updatedOrder.id ? { ...entry, order: updatedOrder } : entry)),
    );
    setLookupResult((prev) =>
      prev && prev.order.id === updatedOrder.id ? { ...prev, order: updatedOrder } : prev,
    );
  }

  function copyValue(key: string, value: string) {
    if (!navigator.clipboard) {
      setBanner({ kind: 'info', message: 'Copy manually from the displayed field.' });
      return;
    }
    navigator.clipboard
      .writeText(value)
      .then(() => {
        setCopiedField(key);
        setTimeout(() => setCopiedField((cur) => (cur === key ? null : cur)), 1800);
      })
      .catch(() => {
        setBanner({ kind: 'info', message: 'Clipboard access blocked; copy the value manually.' });
      });
  }

  async function handleCreateOrder(e: FormEvent) {
    e.preventDefault();
    setBanner(null);
    setSubmittingOrder(true);
    try {
      const created = await createOrder({
        url: normalizeHttpInput(urlInput),
        email: emailInput.trim(),
        name: nameInput.trim(),
        authorization: authInput.trim(),
        consent: consentChecked,
        assessmentMode: assessmentModeInput,
      });
      setSessionOrders((prev) => [{ order: created.order, clientToken: created.clientToken }, ...prev]);
      setUrlInput('');
      setEmailInput('');
      setNameInput('');
      setAuthInput('');
      setConsentChecked(false);
      setBanner({
        kind: 'success',
        message: `Order ${created.order.id} created. Save your Order Access Token, publish the DNS/.well-known verification token, and submit your USDT TRC20 TXID.`,
      });
    } catch (err) {
      setBanner({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to create order.',
      });
    } finally {
      setSubmittingOrder(false);
    }
  }

  async function handleCheckOwnership(orderId: string, auth: { adminToken?: string; clientToken?: string }) {
    setBusyOrderId(orderId);
    setBanner(null);
    try {
      const res = await checkOrderOwnership(orderId, auth);
      syncClientOrderUpdate(res.order);
      if (auth.adminToken) await refreshAdmin(auth.adminToken);
      setBanner({
        kind: res.verified ? 'success' : 'info',
        message: res.detail,
      });
    } catch (err) {
      setBanner({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Ownership check failed.',
      });
    } finally {
      setBusyOrderId(null);
    }
  }

  async function handleSubmitTxid(orderId: string, clientToken: string) {
    const txid = (txDrafts[orderId] || '').trim();
    if (!txid) {
      setBanner({ kind: 'error', message: 'Enter your 64-character TRON TXID first.' });
      return;
    }
    setBusyOrderId(orderId);
    setBanner(null);
    try {
      const res = await submitOrderTxid(orderId, clientToken, txid);
      syncClientOrderUpdate(res.order);
      setTxDrafts((prev) => ({ ...prev, [orderId]: '' }));
      setBanner({
        kind: res.order.status === 'payment_rejected' ? 'error' : 'success',
        message:
          res.order.status === 'payment_rejected'
            ? res.order.rejectionReason || `TXID rejected for ${orderId}.`
            : res.auditAutoResult?.triggered && res.auditAutoResult.ok
              ? `USDT TRC20 TXID verified on-chain for ${orderId} and AI audit completed.`
              : `TXID recorded for ${orderId}. Once payment is confirmed and authorization is verified, the AI audit runs automatically.`,
      });
    } catch (err) {
      setBanner({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Failed to submit TXID.',
      });
    } finally {
      setBusyOrderId(null);
    }
  }

  async function handleRequestRemediation(orderId: string, clientToken: string) {
    setBusyOrderId(orderId);
    setBanner(null);
    try {
      const pkg = remPackageDraft[orderId] || 'headers_tls';
      const notes = (remNotesDraft[orderId] || '').trim();
      const res = await requestRemediationService(orderId, clientToken, pkg, notes);
      syncClientOrderUpdate(res.order);
      setBanner({
        kind: 'success',
        message: `Remediation service requested for ${orderId}. Send the USDT TRC20 amount and submit the TXID below.`,
      });
    } catch (err) {
      setBanner({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to request remediation service.',
      });
    } finally {
      setBusyOrderId(null);
    }
  }

  async function handleSubmitRemediationTxid(orderId: string, clientToken: string) {
    const txid = (remTxDrafts[orderId] || '').trim();
    if (!txid) {
      setBanner({ kind: 'error', message: 'Enter your 64-character TRON remediation TXID first.' });
      return;
    }
    setBusyOrderId(orderId);
    setBanner(null);
    try {
      const res = await submitRemediationTxid(orderId, clientToken, txid);
      syncClientOrderUpdate(res.order);
      setRemTxDrafts((prev) => ({ ...prev, [orderId]: '' }));
      setBanner({
        kind: 'success',
        message: `Remediation TXID recorded for ${orderId}. Pending administrator verification.`,
      });
    } catch (err) {
      setBanner({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Failed to submit remediation TXID.',
      });
    } finally {
      setBusyOrderId(null);
    }
  }

  async function handleRunRetest(orderId: string, auth: { adminToken?: string; clientToken?: string }) {
    setBusyOrderId(orderId);
    setBanner(null);
    try {
      const res = await runAuthorizedRetest(orderId, auth);
      syncClientOrderUpdate(res.order);
      if (auth.adminToken) await refreshAdmin(auth.adminToken);
      setBanner({
        kind: 'success',
        message: `Authorized post-remediation re-test completed for ${orderId}.`,
      });
    } catch (err) {
      setBanner({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Re-test failed.',
      });
    } finally {
      setBusyOrderId(null);
    }
  }

  async function handleLookupOrder(e: FormEvent) {
    e.preventDefault();
    setBanner(null);
    setLookupBusy(true);
    try {
      const cleanId = lookupId.trim().toUpperCase();
      const cleanToken = lookupToken.trim();
      const res = await fetchOrderWithToken(cleanId, cleanToken);
      setLookupResult({ order: res.order, clientToken: cleanToken });
    } catch (err) {
      setLookupResult(null);
      setBanner({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to locate order.',
      });
    } finally {
      setLookupBusy(false);
    }
  }

  async function handleRefreshSessionOrder(orderId: string, clientToken: string) {
    setBusyOrderId(orderId);
    try {
      const res = await fetchOrderWithToken(orderId, clientToken);
      syncClientOrderUpdate(res.order);
    } catch (err) {
      setBanner({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to refresh order.',
      });
    } finally {
      setBusyOrderId(null);
    }
  }

  async function handleAdminClaim(e: FormEvent) {
    e.preventDefault();
    setBanner(null);
    if (adminPasswordInput !== adminConfirmPasswordInput) {
      setBanner({ kind: 'error', message: 'Administrator passwords do not match.' });
      return;
    }
    setAdminAuthBusy(true);
    try {
      const res = await claimAdminAccess(adminPasswordInput, adminClaimTokenInput.trim());
      setAdminToken(res.token);
      setAdminPasswordInput('');
      setAdminConfirmPasswordInput('');
      setAdminClaimTokenInput('');
      await refreshAdmin(res.token);
      setBanner({
        kind: 'success',
        message: 'Administrator access claimed. Configure ADMIN_PASSCODE and SESSION_SECRET in Secrets before public deployment.',
      });
    } catch (err) {
      setBanner({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Failed to claim administrator access.',
      });
    } finally {
      setAdminAuthBusy(false);
    }
  }

  async function handleAdminLogin(e: FormEvent) {
    e.preventDefault();
    setBanner(null);
    setAdminAuthBusy(true);
    try {
      const res = await loginAdmin(adminPasswordInput);
      setAdminToken(res.token);
      setAdminPasswordInput('');
      await refreshAdmin(res.token);
    } catch (err) {
      setBanner({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Invalid administrator credentials.',
      });
    } finally {
      setAdminAuthBusy(false);
    }
  }

  async function handleAdminLogout() {
    const tok = adminToken;
    setAdminToken(null);
    setAdminDashboard(null);
    setActiveAdminModal(null);
    setAdminCreatedOrder(null);
    if (tok) {
      try {
        await logoutAdmin(tok);
      } catch {
        // Token cleared client-side regardless
      }
    }
    setBanner({ kind: 'info', message: 'Signed out and revoked administrator session.' });
  }

  async function handleAdminAddOrder(e: FormEvent) {
    e.preventDefault();
    if (!adminToken) return;
    setAdminAddBusy(true);
    setBanner(null);
    try {
      const created = await createAdminOrder(adminToken, {
        url: normalizeHttpInput(adminAddUrl),
        email: adminAddEmail.trim(),
        name: adminAddName.trim(),
        authorization: adminAddAuth.trim(),
        ownershipVerified: adminAddOwnership,
        testingAuthorized: adminAddTesting,
        allowSafeActiveChecks: adminAddActiveChecks,
        assessmentMode: adminAddActiveChecks ? 'safe_active_validation' : 'passive_zap_baseline',
      });
      setAdminCreatedOrder(created);
      setAdminAddUrl('');
      setAdminAddEmail('');
      setAdminAddName('');
      setAdminAddAuth('');
      setAdminAddActiveChecks(false);
      await refreshAdmin(adminToken);
      setBanner({
        kind: 'success',
        message: `Order ${created.order.id} added from Admin Console.`,
      });
    } catch (err) {
      setBanner({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to add order.',
      });
    } finally {
      setAdminAddBusy(false);
    }
  }

  async function handleAddAllowlistEntry(e: FormEvent) {
    e.preventDefault();
    if (!adminToken) return;
    setAllowlistBusy(true);
    setBanner(null);
    try {
      const res = await createAllowlistEntry(adminToken, {
        kind: allowlistKind,
        value: allowlistValue.trim(),
        label: allowlistLabel.trim(),
        allowSafeActiveChecks: allowlistActiveChecks,
      });
      setAllowlistEntries(res.allowlist);
      setAllowlistValue('');
      setAllowlistLabel('');
      setAllowlistActiveChecks(false);
      setBanner({
        kind: 'success',
        message: `Scope allowlist rule saved (${res.entry.kind}: ${res.entry.value}).`,
      });
    } catch (err) {
      setBanner({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to save allowlist entry.',
      });
    } finally {
      setAllowlistBusy(false);
    }
  }

  async function handleToggleAllowlistField(
    entryId: string,
    patch: Partial<{ active: boolean; allowSafeActiveChecks: boolean }>,
  ) {
    if (!adminToken) return;
    setAllowlistBusy(true);
    setBanner(null);
    try {
      const res = await updateAllowlistEntry(adminToken, entryId, patch);
      setAllowlistEntries(res.allowlist);
    } catch (err) {
      setBanner({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to update allowlist entry.',
      });
    } finally {
      setAllowlistBusy(false);
    }
  }

  async function handleDeleteAllowlist(entryId: string) {
    if (!adminToken) return;
    setAllowlistBusy(true);
    setBanner(null);
    try {
      const res = await deleteAllowlistEntry(adminToken, entryId);
      setAllowlistEntries(res.allowlist);
      setBanner({ kind: 'info', message: 'Removed target from active scope allowlist.' });
    } catch (err) {
      setBanner({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to delete allowlist entry.',
      });
    } finally {
      setAllowlistBusy(false);
    }
  }

  async function handleStartLab(targetId: LabAppId) {
    if (!adminToken) return;
    setLabBusyId(targetId);
    setBanner(null);
    try {
      const res = await startLabTarget(adminToken, targetId);
      setLabTargets(res.targets);
      setBanner({
        kind: 'success',
        message: `Started ${res.target.name} on ${res.target.url} (${res.target.profile} posture).`,
      });
    } catch (err) {
      setBanner({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to start local lab server.',
      });
    } finally {
      setLabBusyId(null);
    }
  }

  async function handleStopLab(targetId: LabAppId) {
    if (!adminToken) return;
    setLabBusyId(targetId);
    setBanner(null);
    try {
      const res = await stopLabTarget(adminToken, targetId);
      setLabTargets(res.targets);
      setBanner({ kind: 'info', message: `Stopped local lab server (${targetId}).` });
    } catch (err) {
      setBanner({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to stop local lab server.',
      });
    } finally {
      setLabBusyId(null);
    }
  }

  async function handleSwitchLabProfile(targetId: LabAppId, profile: LabPostureProfile) {
    if (!adminToken) return;
    setLabBusyId(targetId);
    setBanner(null);
    try {
      const res = await setLabTargetProfile(adminToken, targetId, profile);
      setLabTargets(res.targets);
      setBanner({
        kind: 'info',
        message: `Switched ${res.target.name} security posture to "${profile}". Run a scan or verification re-test to observe live differences.`,
      });
    } catch (err) {
      setBanner({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to change lab posture.',
      });
    } finally {
      setLabBusyId(null);
    }
  }

  async function handleScanLab(targetId: LabAppId) {
    if (!adminToken) return;
    setLabBusyId(targetId);
    setBanner(null);
    try {
      const mode = labModeDraft[targetId] || 'safe_active_validation';
      const res = await runLabScan(adminToken, targetId, mode);
      setLabScanResults((prev) => ({ ...prev, [targetId]: res }));
      setLabRetestResults((prev) => {
        const next = { ...prev };
        delete next[targetId];
        return next;
      });
      await refreshAdmin(adminToken);
      setBanner({
        kind: 'success',
        message: `Live Lab ${mode} scan finished: ${res.report.findings?.length ?? 0} verified finding(s) observed.`,
      });
    } catch (err) {
      setBanner({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Local Lab scan failed.',
      });
    } finally {
      setLabBusyId(null);
    }
  }

  async function handleRetestLab(targetId: LabAppId) {
    if (!adminToken) return;
    const prevScan = labScanResults[targetId];
    if (!prevScan) return;
    setLabBusyId(targetId);
    setBanner(null);
    try {
      const res = await runLabRetest(
        adminToken,
        targetId,
        prevScan.report,
        prevScan.report.assessmentMode,
      );
      setLabRetestResults((prev) => ({ ...prev, [targetId]: res }));
      await refreshAdmin(adminToken);
      setBanner({
        kind: res.retest.verificationOutcome === 'all_verified_fixed' ? 'success' : 'info',
        message: `Lab verification re-test: ${res.retest.resolvedFindings.length} resolved, ${res.retest.remainingFindings.length} remaining.`,
      });
    } catch (err) {
      setBanner({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Local Lab re-test failed.',
      });
    } finally {
      setLabBusyId(null);
    }
  }

  async function handleConfirmPayment(orderId: string) {
    if (!adminToken) return;
    setBusyOrderId(orderId);
    setBanner(null);
    try {
      const res = await confirmOrderPayment(adminToken, orderId);
      await refreshAdmin(adminToken);
      if (res.auditAutoResult?.triggered && res.auditAutoResult.ok) {
        setBanner({
          kind: 'success',
          message: `Payment confirmed for ${orderId} and AI security audit completed automatically.`,
        });
      } else if (res.auditAutoResult?.triggered && !res.auditAutoResult.ok) {
        setBanner({
          kind: 'error',
          message: `Payment confirmed for ${orderId}, but automatic AI audit reported: ${res.auditAutoResult.error}`,
        });
      } else {
        setBanner({
          kind: 'info',
          message: `Payment confirmed for ${orderId}. Both domain ownership and testing scope authorization are required before running the AI security audit.`,
        });
      }
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setAdminToken(null);
        setAdminDashboard(null);
      }
      setBanner({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to confirm payment.',
      });
    } finally {
      setBusyOrderId(null);
    }
  }

  async function handleVerifyOrderTxidOnChain(orderId: string) {
    if (!adminToken) return;
    setBusyOrderId(orderId);
    setBanner(null);
    try {
      const res = await verifyOrderTxidOnChain(adminToken, orderId);
      await refreshAdmin(adminToken);
      setBanner({
        kind: res.verificationStatus === 'verified' ? 'success' : res.verificationStatus === 'rejected' ? 'error' : 'info',
        message: res.detail,
      });
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setAdminToken(null);
        setAdminDashboard(null);
      }
      setBanner({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to query TRON blockchain.',
      });
    } finally {
      setBusyOrderId(null);
    }
  }

  async function handleVerifyRemTxidOnChain(orderId: string) {
    if (!adminToken) return;
    setBusyOrderId(orderId);
    setBanner(null);
    try {
      const res = await verifyRemediationTxidOnChain(adminToken, orderId);
      await refreshAdmin(adminToken);
      setBanner({
        kind: res.verificationStatus === 'verified' ? 'success' : res.verificationStatus === 'rejected' ? 'error' : 'info',
        message: res.detail,
      });
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setAdminToken(null);
        setAdminDashboard(null);
      }
      setBanner({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to query TRON blockchain.',
      });
    } finally {
      setBusyOrderId(null);
    }
  }

  async function handleVerifyAuthorizationSubmit(order: OrderView) {
    if (!adminToken) return;
    const orderId = order.id;
    setBusyOrderId(orderId);
    setBanner(null);
    try {
      const allowActive =
        confirmActiveChecksDraft[orderId] ??
        (order.assessmentMode === 'safe_active_validation');
      await verifyOrderAuthorization(
        adminToken,
        orderId,
        authNotesDraft[orderId] || '',
        Boolean(confirmOwnershipDraft[orderId]),
        allowActive,
      );
      setActiveAdminModal(null);
      await refreshAdmin(adminToken);
      setBanner({ kind: 'success', message: `Authorization scope updated for ${orderId}.` });
    } catch (err) {
      setBanner({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to verify authorization.',
      });
    } finally {
      setBusyOrderId(null);
    }
  }

  async function handleRejectPaymentSubmit(orderId: string) {
    if (!adminToken) return;
    setBusyOrderId(orderId);
    setBanner(null);
    try {
      await rejectOrderPayment(adminToken, orderId, rejectReasonDraft[orderId] || '');
      setActiveAdminModal(null);
      await refreshAdmin(adminToken);
      setBanner({ kind: 'info', message: `Payment rejected for ${orderId}.` });
    } catch (err) {
      setBanner({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to reject payment.',
      });
    } finally {
      setBusyOrderId(null);
    }
  }

  async function handlePrepareReportSubmit(orderId: string) {
    if (!adminToken) return;
    setBusyOrderId(orderId);
    setBanner(null);
    try {
      const linkVal = reportLinkDraft[orderId] ? normalizeHttpInput(reportLinkDraft[orderId]) : '';
      await prepareOrderReport(
        adminToken,
        orderId,
        reportSummaryDraft[orderId] || '',
        linkVal,
      );
      setActiveAdminModal(null);
      await refreshAdmin(adminToken);
      setBanner({ kind: 'success', message: `AI security audit completed for ${orderId}.` });
    } catch (err) {
      await refreshAdmin(adminToken);
      setBanner({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to execute AI security audit.',
      });
    } finally {
      setBusyOrderId(null);
    }
  }

  async function handleConfirmRemediationPay(orderId: string) {
    if (!adminToken) return;
    setBusyOrderId(orderId);
    setBanner(null);
    try {
      await confirmRemediationPayment(adminToken, orderId);
      await refreshAdmin(adminToken);
      setBanner({ kind: 'success', message: `Remediation payment confirmed for ${orderId}.` });
    } catch (err) {
      setBanner({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to confirm remediation payment.',
      });
    } finally {
      setBusyOrderId(null);
    }
  }

  async function handleRejectRemediationPay(orderId: string) {
    if (!adminToken) return;
    setBusyOrderId(orderId);
    setBanner(null);
    try {
      await rejectRemediationPayment(adminToken, orderId, 'Remediation TXID could not be confirmed.');
      await refreshAdmin(adminToken);
      setBanner({ kind: 'info', message: `Remediation payment rejected for ${orderId}.` });
    } catch (err) {
      setBanner({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to reject remediation payment.',
      });
    } finally {
      setBusyOrderId(null);
    }
  }

  async function handleCompleteRemediationSubmit(orderId: string) {
    if (!adminToken) return;
    const summary = (remCompleteDraft[orderId] || '').trim();
    if (summary.length < 15) {
      setBanner({
        kind: 'error',
        message: 'Enter at least 15 characters documenting the exact remediation changes delivered.',
      });
      return;
    }
    setBusyOrderId(orderId);
    setBanner(null);
    try {
      await completeRemediationWork(adminToken, orderId, summary);
      setActiveAdminModal(null);
      await refreshAdmin(adminToken);
      setBanner({
        kind: 'success',
        message: `Remediation delivery logged for ${orderId}. Run verification re-test to confirm live fixes.`,
      });
    } catch (err) {
      setBanner({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to log remediation delivery.',
      });
    } finally {
      setBusyOrderId(null);
    }
  }

  async function handleSaveWallet(e: FormEvent) {
    e.preventDefault();
    if (!adminToken) return;
    setBanner(null);
    try {
      const res = await updateAdminWallet(adminToken, walletDraft.trim());
      setConfig((prev) => ({ ...prev, walletAddress: res.walletAddress }));
      await refreshAdmin(adminToken);
      setBanner({ kind: 'success', message: 'Receiving USDT TRC20 wallet updated on server.' });
    } catch (err) {
      setBanner({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Invalid TRON wallet address.',
      });
    }
  }

  async function handleDownload(orderId: string, auth: { adminToken?: string; clientToken?: string }) {
    try {
      await downloadAuthorizedReport(orderId, auth);
    } catch (err) {
      setBanner({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to download report.',
      });
    }
  }

  async function handleExportZip() {
    if (!adminToken) return;
    setBanner(null);
    try {
      await downloadAdminProjectZip(adminToken);
      setBanner({ kind: 'success', message: 'Complete clean project ZIP downloaded.' });
    } catch (err) {
      setBanner({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to export project ZIP.',
      });
    }
  }

  function renderFindingsSection(order: OrderView) {
    if (!order.report) return null;
    const { report } = order;
    return (
      <div className="pt-4 border-t border-zinc-800 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-0.5">
            <div className="flex flex-wrap items-center gap-2 text-xs text-zinc-400">
              <span className="font-semibold text-zinc-100">AI Security Audit Report</span>
              {report.overallRiskRating && (
                <>
                  <span aria-hidden="true">·</span>
                  <span className="font-semibold text-red-400">
                    Overall Risk: {report.overallRiskRating}
                  </span>
                </>
              )}
              {report.model && (
                <>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono text-zinc-400">{report.model}</span>
                </>
              )}
            </div>
            <p className="text-xs text-zinc-400">
              Generated <span className="font-mono">{formatDate(report.created)}</span>
            </p>
          </div>
          <button
            type="button"
            onClick={() =>
              handleDownload(
                order.id,
                adminToken && activeTab === 'admin'
                  ? { adminToken }
                  : {
                      clientToken:
                        sessionOrders.find((s) => s.order.id === order.id)?.clientToken ||
                        lookupResult?.clientToken,
                    },
              )
            }
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold bg-red-600 text-white rounded-lg hover:bg-red-500 transition-colors whitespace-nowrap shrink-0"
          >
            <Download className="w-3.5 h-3.5" />
            Download full report
          </button>
        </div>

        <p className="text-xs text-zinc-200 leading-relaxed">{report.summary}</p>

        {isSafeHttpUrl(report.reportLink) && (
          <div className="text-xs text-zinc-300 flex items-center gap-2">
            <span className="text-zinc-400">Reference link:</span>
            <a
              href={report.reportLink}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 text-red-400 hover:text-red-300 break-all"
            >
              <span>{report.reportLink}</span>
              <ExternalLink className="w-3 h-3 shrink-0" />
            </a>
          </div>
        )}

        {report.rejectedHallucinations && report.rejectedHallucinations.length > 0 && (
          <div className="border border-amber-900/60 bg-amber-950/20 rounded-xl p-3 text-xs text-amber-200">
            Telemetry guard filtered {report.rejectedHallucinations.length} unverified AI claim(s) that lacked observed evidence.
          </div>
        )}

        {report.findings && report.findings.length > 0 && (
          <div className="space-y-3">
            <h4 className="text-xs font-semibold text-zinc-300">
              Severity-Classified Findings ({report.findings.length})
            </h4>
            {report.findings.map((f) => (
              <div
                key={f.id}
                className="border border-zinc-800 bg-[#070709] rounded-xl p-4 space-y-2 text-xs"
              >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="space-y-0.5">
                    <span className="font-semibold text-zinc-100">
                      <span className="font-mono text-zinc-400 mr-1.5">{f.id}</span>
                      {f.title}
                    </span>
                    <div className="flex flex-wrap items-center gap-2 text-[11px] text-zinc-400">
                      {f.affectedComponent && <span>Component: {f.affectedComponent}</span>}
                      {f.confidence && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span>Confidence: {f.confidence}</span>
                        </>
                      )}
                      {f.verificationStatus && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span className="text-zinc-300">Status: {f.verificationStatus}</span>
                        </>
                      )}
                    </div>
                  </div>
                  <span
                    className={`px-2 py-0.5 rounded border text-[11px] font-semibold ${
                      SEVERITY_STYLE[f.severity] || SEVERITY_STYLE.Info
                    }`}
                  >
                    {f.severity}
                  </span>
                </div>
                <p className="text-zinc-400">
                  <strong className="text-zinc-300">Observed evidence:</strong> {f.evidence}
                </p>
                <p className="text-zinc-400">
                  <strong className="text-zinc-300">Impact:</strong> {f.impact}
                </p>
                <p className="text-zinc-200">
                  <strong className="text-red-400">How to fix:</strong> {f.remediation}
                </p>
                {f.codeExample && (
                  <pre className="bg-[#111216] border border-zinc-800 rounded-lg p-2.5 font-mono text-[11px] text-zinc-200 overflow-x-auto whitespace-pre-wrap">
                    {f.codeExample}
                  </pre>
                )}
              </div>
            ))}
          </div>
        )}

        {order.telemetry && (
          <div className="border border-zinc-800 bg-[#070709]/80 rounded-xl p-3.5 space-y-2 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-semibold text-zinc-200">Observed Live Passive &amp; Active Telemetry</span>
              <span className="font-mono text-zinc-400">
                HTTP {order.telemetry.statusCode} · IP {order.telemetry.resolvedIp}
              </span>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 text-zinc-400">
              <div>
                <span className="text-zinc-300 font-medium block">TLS Transport</span>
                <span>
                  {order.telemetry.tls.connected
                    ? `${order.telemetry.tls.protocol || 'TLS'} (${order.telemetry.tls.authorized ? 'Trusted cert' : 'Cert warning'})`
                    : 'No HTTPS TLS'}
                </span>
              </div>
              <div>
                <span className="text-zinc-300 font-medium block">Core Security Headers</span>
                <span>
                  HSTS: {order.telemetry.securityHeaders.strictTransportSecurity ? 'Yes' : 'No'} · CSP:{' '}
                  {order.telemetry.securityHeaders.contentSecurityPolicy ? 'Yes' : 'No'} · Nosniff:{' '}
                  {order.telemetry.securityHeaders.xContentTypeOptions ? 'Yes' : 'No'}
                </span>
              </div>
              <div>
                <span className="text-zinc-300 font-medium block">DNS Email &amp; CA Controls</span>
                <span>
                  SPF: {order.telemetry.dns.hasSpf ? 'Yes' : 'No'} · DMARC:{' '}
                  {order.telemetry.dns.hasDmarc ? 'Yes' : 'No'} · CAA:{' '}
                  {order.telemetry.dns.hasCaa ? 'Yes' : 'No'}
                </span>
              </div>
            </div>
            {order.telemetry.zapIntegration && (
              <p className="text-[11px] text-zinc-400 border-t border-zinc-800/80 pt-2">
                <strong className="text-zinc-300">ZAP Baseline Engine:</strong>{' '}
                {order.telemetry.zapIntegration.detail}
              </p>
            )}
            {order.activeValidation && (
              <p className="text-[11px] text-zinc-400 border-t border-zinc-800/80 pt-2">
                <strong className="text-zinc-300">Safe Active Validation:</strong>{' '}
                {order.activeValidation.totalRequestsMade} non-destructive probes · TRACE enabled:{' '}
                {order.activeValidation.httpMethods.traceEnabled ? 'Yes' : 'No'} · CORS reflection:{' '}
                {order.activeValidation.corsReflection.reflectedArbitraryOrigin ||
                order.activeValidation.corsReflection.reflectedNullOrigin
                  ? 'Yes'
                  : 'No'}{' '}
                · Exposed paths: {order.activeValidation.exposedPaths.filter((p) => p.matched).length} · Unauth APIs:{' '}
                {order.activeValidation.unauthenticatedApiEndpoints.filter((u) => u.matched).length}
              </p>
            )}
          </div>
        )}

        {report.passedControls && report.passedControls.length > 0 && (
          <div className="border border-zinc-800 bg-[#070709]/70 rounded-xl p-3.5 space-y-1.5 text-xs">
            <div className="font-semibold text-emerald-300">Verified Security Controls</div>
            <ul className="list-disc list-inside text-zinc-300 space-y-0.5">
              {report.passedControls.map((c, idx) => (
                <li key={idx}>{c}</li>
              ))}
            </ul>
          </div>
        )}

        {order.retest && (
          <div
            className={`border rounded-xl p-4 space-y-3 text-xs ${
              order.retest.verificationOutcome === 'all_verified_fixed'
                ? 'border-emerald-900/60 bg-emerald-950/20'
                : order.retest.verificationOutcome === 'partially_fixed'
                  ? 'border-amber-900/60 bg-amber-950/20'
                  : 'border-red-900/70 bg-red-950/20'
            }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span
                className={`font-semibold ${
                  order.retest.verificationOutcome === 'all_verified_fixed'
                    ? 'text-emerald-300'
                    : order.retest.verificationOutcome === 'partially_fixed'
                      ? 'text-amber-300'
                      : 'text-red-300'
                }`}
              >
                Post-Remediation Re-Test:{' '}
                {order.retest.verificationOutcome === 'all_verified_fixed'
                  ? 'Fixes verified on live scan'
                  : order.retest.verificationOutcome === 'partially_fixed'
                    ? 'Partially fixed — weaknesses remain'
                    : 'No posture changes detected — fixes unverified'}
              </span>
              <span className="font-mono text-zinc-400">{formatDate(order.retest.testedAt)}</span>
            </div>
            <p className="text-zinc-200 leading-relaxed">{order.retest.summary}</p>
            {order.retest.findingResults && order.retest.findingResults.length > 0 && (
              <div className="space-y-1.5 pt-1 border-t border-zinc-800/60">
                <div className="font-semibold text-zinc-300">Per-Finding Verification</div>
                {order.retest.findingResults.map((fr) => (
                  <div key={`${fr.findingId}-${fr.controlKey}`} className="flex flex-wrap items-start justify-between gap-2 text-[11px]">
                    <span className="text-zinc-200">
                      <span className="font-mono text-zinc-400 mr-1">{fr.findingId}</span>
                      {fr.title} — <span className="text-zinc-400">{fr.evidence}</span>
                    </span>
                    <span
                      className={`font-mono font-semibold uppercase shrink-0 ${
                        fr.status === 'resolved' ? 'text-emerald-300' : 'text-red-300'
                      }`}
                    >
                      {fr.status}
                    </span>
                  </div>
                ))}
              </div>
            )}
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 pt-1">
              <div>
                <span className="text-emerald-300 font-semibold block">Resolved</span>
                <span className="text-zinc-300">
                  {order.retest.resolvedFindings.join(', ') || 'None'}
                </span>
              </div>
              <div>
                <span className="text-amber-300 font-semibold block">Remaining</span>
                <span className="text-zinc-300">
                  {order.retest.remainingFindings.join(', ') || 'None'}
                </span>
              </div>
              <div>
                <span className="text-red-300 font-semibold block">New</span>
                <span className="text-zinc-300">
                  {order.retest.newFindings.join(', ') || 'None'}
                </span>
              </div>
            </div>
          </div>
        )}
      </div>
    );
  }

  function renderOrderCard(entry: SessionOrderEntry, showTokenOnce: boolean) {
    const { order, clientToken } = entry;
    const statusInfo = STATUS_LABELS[order.status];
    const canSubmitTx = order.status === 'awaiting_payment' || order.status === 'payment_rejected';
    const remStatusInfo = order.remediation
      ? REMEDIATION_STATUS_LABELS[order.remediation.status]
      : null;

    return (
      <div
        key={order.id}
        className="border border-zinc-800 bg-[#111216] rounded-xl p-5 space-y-4"
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2 text-xs text-zinc-400">
              <span className="font-mono text-sm font-semibold text-zinc-100">{order.id}</span>
              <span aria-hidden="true">·</span>
              <span className={`font-medium ${statusInfo.colorClass}`}>{statusInfo.label}</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">${order.amount} USD</span>
            </div>
            {isSafeHttpUrl(order.url) ? (
              <a
                href={order.url}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1.5 text-sm text-zinc-200 hover:text-red-400 break-all transition-colors"
              >
                <span>{order.url}</span>
                <ExternalLink className="w-3.5 h-3.5 shrink-0" />
              </a>
            ) : (
              <p className="text-sm text-zinc-200 break-all">{order.url}</p>
            )}
          </div>
          <button
            type="button"
            onClick={() => handleRefreshSessionOrder(order.id, clientToken)}
            disabled={busyOrderId === order.id}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-zinc-200 border border-zinc-700 rounded-lg hover:bg-zinc-800 transition-colors whitespace-nowrap shrink-0"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh status
          </button>
        </div>

        {showTokenOnce && (
          <div className="border border-zinc-800 bg-[#070709] rounded-lg p-3.5 space-y-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-zinc-300">
                Order Access Token (held in memory only — save before closing tab)
              </span>
              <button
                type="button"
                onClick={() => copyValue(`tok-${order.id}`, clientToken)}
                className="inline-flex items-center gap-1 text-xs font-medium text-red-400 hover:text-red-300 whitespace-nowrap shrink-0"
              >
                {copiedField === `tok-${order.id}` ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                {copiedField === `tok-${order.id}` ? 'Copied' : 'Copy token'}
              </button>
            </div>
            <p className="font-mono text-xs text-zinc-200 break-all select-all">{clientToken}</p>
          </div>
        )}

        <div className="border border-zinc-800 bg-[#070709]/80 rounded-lg p-3.5 space-y-2">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-medium text-zinc-300">
              Domain Ownership DNS TXT / <span className="font-mono">.well-known/whitehat-agency.txt</span> Token
            </span>
            <button
              type="button"
              onClick={() => copyValue(`dns-${order.id}`, order.verifyToken)}
              className="inline-flex items-center gap-1 text-xs font-medium text-red-400 hover:text-red-300 whitespace-nowrap shrink-0"
            >
              {copiedField === `dns-${order.id}` ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
              {copiedField === `dns-${order.id}` ? 'Copied' : 'Copy record'}
            </button>
          </div>
          <p className="font-mono text-xs text-zinc-300 break-all">{order.verifyToken}</p>
          <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
            <div className="space-y-0.5 text-xs text-zinc-400">
              <p>
                Domain ownership:{' '}
                <span className={order.ownershipVerified ? 'text-emerald-300' : 'text-amber-300'}>
                  {order.ownershipVerified ? `Verified (${order.ownershipMethod})` : 'Pending verification'}
                </span>
              </p>
              <p>
                Testing scope authorization:{' '}
                <span className={order.testingAuthorized ? 'text-emerald-300' : 'text-amber-300'}>
                  {order.testingAuthorized ? 'Approved by admin' : 'Pending scope approval'}
                </span>
              </p>
            </div>
            {!order.ownershipVerified && (
              <button
                type="button"
                onClick={() => handleCheckOwnership(order.id, { clientToken })}
                disabled={busyOrderId === order.id}
                className="px-3 py-1 text-xs font-medium border border-zinc-700 text-zinc-200 rounded-md hover:bg-zinc-800 disabled:opacity-50"
              >
                Verify live ownership
              </button>
            )}
          </div>
        </div>

        {order.rejectionReason && (
          <div className="border border-red-900/70 bg-red-950/30 rounded-lg p-3 text-xs text-red-200">
            Rejection note: {order.rejectionReason}
          </div>
        )}

        {order.auditError && (
          <div className="border border-red-900/70 bg-red-950/30 rounded-lg p-3 text-xs text-red-200">
            Audit error: {order.auditError}
          </div>
        )}

        {order.txid && (
          <div className="text-xs text-zinc-400 space-y-1">
            <div>
              Submitted TXID: <span className="font-mono text-zinc-200 break-all">{order.txid}</span>
            </div>
            {order.paymentVerification && (
              <div className="text-[11px] text-zinc-400">
                Verification ({order.paymentVerification.method === 'blockchain_auto' ? 'TRON On-Chain' : 'Manual Admin'}):{' '}
                <span className="text-zinc-300">{order.paymentVerification.detail}</span>
              </div>
            )}
          </div>
        )}

        {canSubmitTx && (
          <div className="flex flex-col sm:flex-row gap-2.5 pt-1">
            <input
              type="text"
              value={txDrafts[order.id] || ''}
              onChange={(e) => setTxDrafts((prev) => ({ ...prev, [order.id]: e.target.value }))}
              placeholder="Paste 64-character TRON TRC20 TXID"
              aria-label="Transaction hash"
              className="flex-1 bg-[#070709] border border-zinc-700 rounded-lg px-3.5 py-2 text-xs font-mono text-zinc-100 placeholder:text-zinc-500 focus:outline-none focus:border-red-500"
            />
            <button
              type="button"
              onClick={() => handleSubmitTxid(order.id, clientToken)}
              disabled={busyOrderId === order.id}
              className="px-4 py-2 text-xs font-semibold bg-red-600 text-white rounded-lg hover:bg-red-500 transition-colors disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              Submit TXID
            </button>
          </div>
        )}

        {renderFindingsSection(order)}

        {/* Paid Remediation & Authorized Re-Test Workflow */}
        {order.report && (
          <div className="pt-4 border-t border-zinc-800 space-y-3">
            {order.remediation && (
              <div className="border border-zinc-800 bg-[#070709] rounded-xl p-4 space-y-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-zinc-100">
                    Remediation ({order.remediation.id}): {order.remediation.packageLabel} (
                    <span className="font-mono text-red-400">${order.remediation.amountUsd}</span>)
                  </span>
                  {remStatusInfo && (
                    <span className={`font-medium ${remStatusInfo.colorClass}`}>
                      {remStatusInfo.label}
                    </span>
                  )}
                </div>
                {order.remediation.rejectionReason && (
                  <p className="text-red-300">Note: {order.remediation.rejectionReason}</p>
                )}
                {order.remediation.completionSummary && (
                  <p className="text-zinc-300">{order.remediation.completionSummary}</p>
                )}
                {(order.remediation.status === 'awaiting_payment' ||
                  order.remediation.status === 'rejected') && (
                  <div className="flex flex-col sm:flex-row gap-2">
                    <input
                      type="text"
                      value={remTxDrafts[order.id] || ''}
                      onChange={(e) =>
                        setRemTxDrafts((prev) => ({ ...prev, [order.id]: e.target.value }))
                      }
                      placeholder={`Paste 64-char TRON TXID for $${order.remediation.amountUsd} USDT`}
                      className="flex-1 bg-[#111216] border border-zinc-700 rounded-lg px-3 py-2 font-mono text-zinc-100"
                    />
                    <button
                      type="button"
                      onClick={() => handleSubmitRemediationTxid(order.id, clientToken)}
                      disabled={busyOrderId === order.id}
                      className="px-4 py-2 font-semibold bg-red-600 text-white rounded-lg hover:bg-red-500 disabled:opacity-50 whitespace-nowrap shrink-0"
                    >
                      Submit remediation TXID
                    </button>
                  </div>
                )}
                {order.remediation.status === 'completed' && (
                  <button
                    type="button"
                    onClick={() => handleRunRetest(order.id, { clientToken })}
                    disabled={busyOrderId === order.id}
                    className="px-4 py-2 font-semibold bg-red-600 text-white rounded-lg hover:bg-red-500 disabled:opacity-50"
                  >
                    {order.retest ? 'Run authorized re-test again' : 'Run authorized verification re-test'}
                  </button>
                )}
                {order.remediation.history && order.remediation.history.length > 0 && (
                  <div className="pt-2 border-t border-zinc-800/70 space-y-1">
                    <div className="text-[11px] font-semibold text-zinc-400">Remediation Timeline</div>
                    {order.remediation.history.map((h, idx) => (
                      <div key={idx} className="text-[11px] text-zinc-400">
                        <span className="font-mono text-zinc-500">{formatDate(h.timestamp)}</span> ·{' '}
                        <span className="text-zinc-300">{h.status}</span> — {h.note}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}

            {(!order.remediation ||
              order.remediation.status === 'completed' ||
              order.remediation.status === 'rejected') && (
              <div className="border border-zinc-800 bg-[#070709] rounded-xl p-4 space-y-3">
                <div className="space-y-1">
                  <h4 className="text-xs font-semibold text-zinc-100">
                    {order.remediation
                      ? 'Request Additional Remediation Service'
                      : 'Optional Paid Remediation & Verification Re-Test'}
                  </h4>
                  <p className="text-xs text-zinc-400">
                    {order.remediation
                      ? 'Submit a new remediation request without overwriting your prior remediation payment and change history.'
                      : 'Need help implementing the security fixes above? Order a separate remediation package with verified re-testing included.'}
                  </p>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  {config.remediationPackages.map((pkg) => {
                    const selected = (remPackageDraft[order.id] || 'headers_tls') === pkg.id;
                    return (
                      <button
                        key={pkg.id}
                        type="button"
                        onClick={() =>
                          setRemPackageDraft((prev) => ({ ...prev, [order.id]: pkg.id }))
                        }
                        className={`text-left border rounded-lg p-3 transition-colors ${
                          selected
                            ? 'border-red-500 bg-red-950/20'
                            : 'border-zinc-800 bg-[#111216] hover:border-zinc-700'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2 text-xs font-semibold text-zinc-100">
                          <span>{pkg.label}</span>
                          <span className="font-mono text-red-400">${pkg.amountUsd}</span>
                        </div>
                        <p className="text-[11px] text-zinc-400 mt-1">{pkg.description}</p>
                      </button>
                    );
                  })}
                </div>
                <input
                  type="text"
                  value={remNotesDraft[order.id] || ''}
                  onChange={(e) =>
                    setRemNotesDraft((prev) => ({ ...prev, [order.id]: e.target.value }))
                  }
                  placeholder="Optional stack / server notes (e.g., Nginx, Cloudflare, Express)..."
                  className="w-full bg-[#111216] border border-zinc-700 rounded-lg px-3 py-2 text-xs text-zinc-100"
                />
                <button
                  type="button"
                  onClick={() => handleRequestRemediation(order.id, clientToken)}
                  disabled={busyOrderId === order.id}
                  className="px-4 py-2 text-xs font-semibold bg-red-600 text-white rounded-lg hover:bg-red-500 disabled:opacity-50"
                >
                  Request paid remediation
                </button>
              </div>
            )}

            {order.remediations && order.remediations.length > 1 && (
              <div className="border border-zinc-800/80 bg-[#070709]/60 rounded-xl p-3.5 space-y-2 text-xs">
                <div className="font-semibold text-zinc-300">
                  Prior Remediation Requests ({order.remediations.length - 1})
                </div>
                {order.remediations.slice(1).map((prevRem) => (
                  <div key={prevRem.id} className="border-t border-zinc-800 pt-2 text-[11px] text-zinc-400 space-y-0.5">
                    <div className="flex flex-wrap justify-between gap-2 text-zinc-300">
                      <span className="font-mono">{prevRem.id} · {prevRem.packageLabel} (${prevRem.amountUsd})</span>
                      <span>{prevRem.status}</span>
                    </div>
                    {prevRem.txid && <div className="font-mono break-all">TXID: {prevRem.txid}</div>}
                    {prevRem.completionSummary && <div>Work: {prevRem.completionSummary}</div>}
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-[#070709] text-zinc-100 flex flex-col">
      {/* Three-zone Top Bar */}
      <header className="border-b border-zinc-800/90 bg-[#070709]/95">
        <div className="max-w-6xl mx-auto px-6 h-16 flex items-center justify-between gap-8">
          <button
            type="button"
            onClick={() => setActiveTab('client')}
            className="text-lg font-bold tracking-tight text-zinc-50 whitespace-nowrap shrink-0 text-left"
          >
            WhiteHat <span className="text-red-500">Agency</span>
          </button>

          <nav className="flex items-center gap-6 text-sm font-medium">
            <button
              type="button"
              onClick={() => setActiveTab('client')}
              className={`py-5 border-b-2 transition-colors whitespace-nowrap shrink-0 ${
                activeTab === 'client'
                  ? 'border-red-500 text-zinc-50'
                  : 'border-transparent text-zinc-400 hover:text-zinc-200'
              }`}
            >
              Client Portal
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('track')}
              className={`py-5 border-b-2 transition-colors whitespace-nowrap shrink-0 ${
                activeTab === 'track'
                  ? 'border-red-500 text-zinc-50'
                  : 'border-transparent text-zinc-400 hover:text-zinc-200'
              }`}
            >
              Track Order
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('admin')}
              className={`py-5 border-b-2 transition-colors whitespace-nowrap shrink-0 ${
                activeTab === 'admin'
                  ? 'border-red-500 text-zinc-50'
                  : 'border-transparent text-zinc-400 hover:text-zinc-200'
              }`}
            >
              Admin Console
            </button>
          </nav>

          <div className="shrink-0">
            {activeTab === 'admin' && adminToken ? (
              <button
                type="button"
                onClick={handleAdminLogout}
                className="px-4 py-2 text-xs font-semibold border border-zinc-700 text-zinc-100 rounded-lg hover:bg-zinc-800 transition-colors whitespace-nowrap shrink-0"
              >
                Sign out
              </button>
            ) : (
              <button
                type="button"
                onClick={() => setActiveTab('client')}
                className="px-4 py-2 text-xs font-semibold bg-red-600 text-white rounded-lg hover:bg-red-500 transition-colors whitespace-nowrap shrink-0"
              >
                Request audit
              </button>
            )}
          </div>
        </div>
      </header>

      <main className="flex-1 max-w-6xl w-full mx-auto px-6 py-10 space-y-8">
        {banner && (
          <div
            role="status"
            className={`border rounded-xl px-4 py-3 text-sm flex items-center justify-between gap-4 ${
              banner.kind === 'error'
                ? 'border-red-800/80 bg-red-950/50 text-red-200'
                : banner.kind === 'success'
                  ? 'border-emerald-800/80 bg-emerald-950/40 text-emerald-200'
                  : 'border-zinc-700 bg-[#111216] text-zinc-200'
            }`}
          >
            <span>{banner.message}</span>
            <button
              type="button"
              onClick={() => setBanner(null)}
              className="text-xs font-medium text-zinc-300 hover:text-white whitespace-nowrap shrink-0"
            >
              Dismiss
            </button>
          </div>
        )}

        {activeTab === 'client' && (
          <div className="space-y-10">
            <section className="max-w-3xl space-y-4">
              <p className="text-xs font-semibold tracking-wide text-red-400">
                AI-powered authorized security audits
              </p>
              <h1 className="text-4xl sm:text-5xl font-bold tracking-tight text-zinc-50 leading-tight text-balance">
                Find security gaps. <span className="text-red-500">Fix them responsibly.</span>
              </h1>
              <p className="text-base text-zinc-400 leading-relaxed max-w-2xl">
                Submit a public website you own or have written permission to assess. After manual USDT TRC20 confirmation and domain authorization verification, our backend executes safe passive HTTP, TLS, and DNS checks and uses Gemini AI to generate a severity-classified remediation report.
              </p>
            </section>

            <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
              {/* Order Form */}
              <section className="lg:col-span-7 border border-zinc-800 bg-[#111216] rounded-2xl p-6 sm:p-8 space-y-6">
                <div className="flex items-baseline justify-between gap-4 border-b border-zinc-800 pb-5">
                  <div>
                    <h2 className="text-xl font-bold text-zinc-50">Request an AI security audit</h2>
                    <p className="text-sm text-zinc-400 mt-1">
                      Safe, non-invasive inspection strictly limited to verified authorized domains.
                    </p>
                  </div>
                  <div className="text-right shrink-0">
                    <span className="font-mono tabular-nums text-2xl font-bold text-red-500">
                      ${config.priceUsd}
                    </span>
                    <span className="text-xs text-zinc-400 block">USD / audit</span>
                  </div>
                </div>

                <form onSubmit={handleCreateOrder} className="space-y-4">
                  <div>
                    <label htmlFor="site-url" className="block text-xs font-medium text-zinc-300 mb-1.5">
                      Public website URL
                    </label>
                    <input
                      id="site-url"
                      type="text"
                      inputMode="url"
                      required
                      value={urlInput}
                      onChange={(e) => setUrlInput(e.target.value)}
                      placeholder="https://yourdomain.com"
                      className="w-full bg-[#070709] border border-zinc-700 rounded-lg px-3.5 py-2.5 text-sm text-zinc-100 placeholder:text-zinc-500 focus:outline-none focus:border-red-500"
                    />
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                    <div>
                      <label htmlFor="client-email" className="block text-xs font-medium text-zinc-300 mb-1.5">
                        Contact email
                      </label>
                      <input
                        id="client-email"
                        type="email"
                        required
                        value={emailInput}
                        onChange={(e) => setEmailInput(e.target.value)}
                        placeholder="security@yourdomain.com"
                        className="w-full bg-[#070709] border border-zinc-700 rounded-lg px-3.5 py-2.5 text-sm text-zinc-100 placeholder:text-zinc-500 focus:outline-none focus:border-red-500"
                      />
                    </div>
                    <div>
                      <label htmlFor="client-name" className="block text-xs font-medium text-zinc-300 mb-1.5">
                        Name or organization (optional)
                      </label>
                      <input
                        id="client-name"
                        type="text"
                        value={nameInput}
                        onChange={(e) => setNameInput(e.target.value)}
                        placeholder="Acme Corp"
                        className="w-full bg-[#070709] border border-zinc-700 rounded-lg px-3.5 py-2.5 text-sm text-zinc-100 placeholder:text-zinc-500 focus:outline-none focus:border-red-500"
                      />
                    </div>
                  </div>

                  <div>
                    <label htmlFor="auth-scope" className="block text-xs font-medium text-zinc-300 mb-1.5">
                      Authorization statement &amp; scope (min 20 characters)
                    </label>
                    <textarea
                      id="auth-scope"
                      required
                      minLength={20}
                      rows={4}
                      value={authInput}
                      onChange={(e) => setAuthInput(e.target.value)}
                      placeholder="State asset ownership or written authorization signer, authorized domain scope, and review window."
                      className="w-full bg-[#070709] border border-zinc-700 rounded-lg px-3.5 py-2.5 text-sm text-zinc-100 placeholder:text-zinc-500 focus:outline-none focus:border-red-500"
                    />
                  </div>

                  <div className="space-y-1.5">
                    <span className="block text-xs font-medium text-zinc-300">Assessment scope profile</span>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                      <button
                        type="button"
                        onClick={() => setAssessmentModeInput('passive_zap_baseline')}
                        className={`text-left border rounded-lg p-3 transition-colors ${
                          assessmentModeInput === 'passive_zap_baseline'
                            ? 'border-red-500 bg-red-950/20'
                            : 'border-zinc-800 bg-[#070709] hover:border-zinc-700'
                        }`}
                      >
                        <div className="text-xs font-semibold text-zinc-100">Passive ZAP Baseline</div>
                        <p className="text-[11px] text-zinc-400 mt-1">
                          Read-only HTTP headers, TLS, DNS, and HTML signal review.
                        </p>
                      </button>
                      <button
                        type="button"
                        onClick={() => setAssessmentModeInput('safe_active_validation')}
                        className={`text-left border rounded-lg p-3 transition-colors ${
                          assessmentModeInput === 'safe_active_validation'
                            ? 'border-red-500 bg-red-950/20'
                            : 'border-zinc-800 bg-[#070709] hover:border-zinc-700'
                        }`}
                      >
                        <div className="text-xs font-semibold text-zinc-100">Passive + Safe Active Validation</div>
                        <p className="text-[11px] text-zinc-400 mt-1">
                          Adds non-destructive CORS, TRACE, config-file, and API auth checks after admin scope approval.
                        </p>
                      </button>
                    </div>
                  </div>

                  <label className="flex items-start gap-3 text-xs text-zinc-300 leading-relaxed cursor-pointer pt-1">
                    <input
                      type="checkbox"
                      required
                      checked={consentChecked}
                      onChange={(e) => setConsentChecked(e.target.checked)}
                      className="mt-0.5 rounded border-zinc-600 bg-[#070709] text-red-600 focus:ring-red-500"
                    />
                    <span>
                      I confirm I own this website or hold written authorization to request an automated passive security analysis. Private IPs, localhost, and unauthorized third-party targets are strictly prohibited.
                    </span>
                  </label>

                  <button
                    type="submit"
                    disabled={submittingOrder}
                    className="w-full sm:w-auto px-6 py-2.5 text-sm font-semibold bg-red-600 text-white rounded-lg hover:bg-red-500 transition-colors disabled:opacity-50"
                  >
                    {submittingOrder ? 'Creating order...' : 'Create order & generate access token'}
                  </button>
                </form>
              </section>

              {/* Payment & Session Orders */}
              <aside className="lg:col-span-5 space-y-6">
                <div className="border border-zinc-800 bg-[#111216] rounded-2xl p-6 space-y-4">
                  <h2 className="text-lg font-bold text-zinc-50">Pay by {config.paymentNetwork}</h2>
                  <p className="text-sm text-zinc-400 leading-relaxed">
                    Create your order, publish your DNS TXT / <span className="font-mono">.well-known</span> verification token, send <span className="font-mono text-red-400">${config.priceUsd}</span> USDT TRC20, and submit your 64-character TXID.
                  </p>

                  <div className="border border-zinc-800 bg-[#070709] rounded-xl p-4 space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs text-zinc-400">Receiving TRON wallet</span>
                      <button
                        type="button"
                        onClick={() => copyValue('wallet', config.walletAddress)}
                        className="inline-flex items-center gap-1 text-xs font-medium text-red-400 hover:text-red-300 whitespace-nowrap shrink-0"
                      >
                        {copiedField === 'wallet' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                        {copiedField === 'wallet' ? 'Copied' : 'Copy address'}
                      </button>
                    </div>
                    <p className="font-mono text-xs text-zinc-100 break-all">{config.walletAddress}</p>
                  </div>

                  <div className="border border-zinc-800 bg-[#070709] rounded-xl p-3.5 text-xs text-zinc-300 space-y-1">
                    <div className="font-semibold text-zinc-100">Automated Post-Confirmation Flow</div>
                    <p className="text-zinc-400">
                      Once admin confirms your TXID and domain ownership is verified, the server runs TLS, HTTP header, cookie, CORS, DNS, and Gemini AI analysis automatically.
                    </p>
                  </div>
                </div>

                <div className="border border-zinc-800 bg-[#111216] rounded-2xl p-6 space-y-4">
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="text-base font-bold text-zinc-50">Orders in this session</h3>
                    <span className="font-mono text-xs text-zinc-400 tabular-nums">
                      {sessionOrders.length} active
                    </span>
                  </div>

                  {sessionOrders.length === 0 ? (
                    <p className="text-sm text-zinc-400 py-4">
                      Orders created in this tab appear here with their private access token, live ownership check, remediation service request, and downloadable AI audit report.
                    </p>
                  ) : (
                    <div className="space-y-4">
                      {sessionOrders.map((entry) => renderOrderCard(entry, true))}
                    </div>
                  )}
                </div>
              </aside>
            </div>
          </div>
        )}

        {activeTab === 'track' && (
          <div className="max-w-3xl mx-auto space-y-6">
            <div className="space-y-2">
              <h1 className="text-3xl font-bold tracking-tight text-zinc-50">Track an existing order</h1>
              <p className="text-sm text-zinc-400">
                Enter your Order ID and private Access Token to view AI findings, submit TXIDs, request paid remediation, or trigger an authorized re-test.
              </p>
            </div>

            <form
              onSubmit={handleLookupOrder}
              className="border border-zinc-800 bg-[#111216] rounded-2xl p-6 space-y-4"
            >
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label htmlFor="lookup-id" className="block text-xs font-medium text-zinc-300 mb-1.5">
                    Order ID
                  </label>
                  <input
                    id="lookup-id"
                    type="text"
                    required
                    value={lookupId}
                    onChange={(e) => setLookupId(e.target.value)}
                    placeholder="WH-A1B2C3D4E5"
                    className="w-full bg-[#070709] border border-zinc-700 rounded-lg px-3.5 py-2.5 text-sm font-mono text-zinc-100 placeholder:text-zinc-500 focus:outline-none focus:border-red-500"
                  />
                </div>
                <div>
                  <label htmlFor="lookup-token" className="block text-xs font-medium text-zinc-300 mb-1.5">
                    Order Access Token
                  </label>
                  <input
                    id="lookup-token"
                    type="password"
                    required
                    value={lookupToken}
                    onChange={(e) => setLookupToken(e.target.value)}
                    placeholder="Paste your 48-character access token"
                    className="w-full bg-[#070709] border border-zinc-700 rounded-lg px-3.5 py-2.5 text-sm font-mono text-zinc-100 placeholder:text-zinc-500 focus:outline-none focus:border-red-500"
                  />
                </div>
              </div>
              <button
                type="submit"
                disabled={lookupBusy}
                className="px-5 py-2.5 text-sm font-semibold bg-red-600 text-white rounded-lg hover:bg-red-500 transition-colors disabled:opacity-50"
              >
                {lookupBusy ? 'Verifying...' : 'Retrieve order'}
              </button>
            </form>

            {lookupResult && renderOrderCard(lookupResult, false)}
          </div>
        )}

        {activeTab === 'admin' && (
          <div className="space-y-8">
            {!adminToken || !adminDashboard ? (
              <div className="max-w-md mx-auto border border-zinc-800 bg-[#111216] rounded-2xl p-6 sm:p-8 space-y-6">
                <div className="space-y-2">
                  <div className="inline-flex items-center gap-2 text-xs font-medium text-red-400">
                    <Lock className="w-4 h-4" />
                    <span>Server-verified access control</span>
                  </div>
                  <h1 className="text-2xl font-bold text-zinc-50">
                    {adminStatus?.authMode === 'locked_corrupted'
                      ? 'Database store locked (recovery required)'
                      : adminStatus?.authMode === 'unclaimed'
                        ? 'Claim administrator access'
                        : 'Administrator sign in'}
                  </h1>
                  <p className="text-sm text-zinc-400 leading-relaxed">
                    {adminStatus?.authMode === 'locked_corrupted'
                      ? 'The persistent store is corrupted or unreadable. Operations are locked fail-closed until store recovery.'
                      : adminStatus?.authMode === 'unclaimed'
                        ? 'No administrator password is configured yet. Claim initial ownership with a strong password (12+ characters). Set ADMIN_PASSCODE in Secrets before deploying publicly.'
                        : adminStatus?.authMode === 'env'
                          ? 'Enter the server ADMIN_PASSCODE configured in your environment secrets.'
                          : 'Sign in with the claimed administrator password. Session tokens remain in memory only.'}
                  </p>
                </div>

                {adminStatus?.authMode === 'unclaimed' ? (
                  <form onSubmit={handleAdminClaim} className="space-y-4">
                    <div>
                      <label htmlFor="claim-pass" className="block text-xs font-medium text-zinc-300 mb-1.5">
                        Create administrator password (min 12 characters)
                      </label>
                      <input
                        id="claim-pass"
                        type="password"
                        required
                        minLength={12}
                        maxLength={128}
                        value={adminPasswordInput}
                        onChange={(e) => setAdminPasswordInput(e.target.value)}
                        className="w-full bg-[#070709] border border-zinc-700 rounded-lg px-3.5 py-2.5 text-sm text-zinc-100 focus:outline-none focus:border-red-500"
                      />
                    </div>
                    <div>
                      <label htmlFor="claim-pass-confirm" className="block text-xs font-medium text-zinc-300 mb-1.5">
                        Confirm password
                      </label>
                      <input
                        id="claim-pass-confirm"
                        type="password"
                        required
                        minLength={12}
                        maxLength={128}
                        value={adminConfirmPasswordInput}
                        onChange={(e) => setAdminConfirmPasswordInput(e.target.value)}
                        className="w-full bg-[#070709] border border-zinc-700 rounded-lg px-3.5 py-2.5 text-sm text-zinc-100 focus:outline-none focus:border-red-500"
                      />
                    </div>
                    {adminStatus?.claimTokenRequired && (
                      <div>
                        <label htmlFor="claim-token" className="block text-xs font-medium text-zinc-300 mb-1.5">
                          Setup claim token (ADMIN_CLAIM_TOKEN)
                        </label>
                        <input
                          id="claim-token"
                          type="password"
                          required
                          value={adminClaimTokenInput}
                          onChange={(e) => setAdminClaimTokenInput(e.target.value)}
                          className="w-full bg-[#070709] border border-zinc-700 rounded-lg px-3.5 py-2.5 text-sm font-mono text-zinc-100 focus:outline-none focus:border-red-500"
                        />
                      </div>
                    )}
                    <button
                      type="submit"
                      disabled={adminAuthBusy}
                      className="w-full px-5 py-2.5 text-sm font-semibold bg-red-600 text-white rounded-lg hover:bg-red-500 transition-colors disabled:opacity-50"
                    >
                      {adminAuthBusy ? 'Saving credentials...' : 'Claim administrator access'}
                    </button>
                  </form>
                ) : (
                  <form onSubmit={handleAdminLogin} className="space-y-4">
                    <div>
                      <label htmlFor="admin-pass" className="block text-xs font-medium text-zinc-300 mb-1.5">
                        Administrator password
                      </label>
                      <input
                        id="admin-pass"
                        type="password"
                        required
                        value={adminPasswordInput}
                        onChange={(e) => setAdminPasswordInput(e.target.value)}
                        className="w-full bg-[#070709] border border-zinc-700 rounded-lg px-3.5 py-2.5 text-sm text-zinc-100 focus:outline-none focus:border-red-500"
                      />
                    </div>
                    <button
                      type="submit"
                      disabled={adminAuthBusy}
                      className="w-full px-5 py-2.5 text-sm font-semibold bg-red-600 text-white rounded-lg hover:bg-red-500 transition-colors disabled:opacity-50"
                    >
                      {adminAuthBusy ? 'Signing in...' : 'Sign in to console'}
                    </button>
                  </form>
                )}
              </div>
            ) : (
              <div className="space-y-8">
                <div className="flex flex-wrap items-end justify-between gap-4">
                  <div className="space-y-1">
                    <h1 className="text-3xl font-bold tracking-tight text-zinc-50">Admin Control Room</h1>
                    <p className="text-sm text-zinc-400">
                      Confirm USDT TRC20 payments to trigger automated AI passive audits, manage paid remediation, and export the clean project ZIP.
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center gap-2.5">
                    <button
                      type="button"
                      onClick={() => setAdminSection('add')}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold bg-red-600 text-white rounded-lg hover:bg-red-500 whitespace-nowrap shrink-0"
                    >
                      <Plus className="w-3.5 h-3.5" />
                      Add website / order
                    </button>
                    <button
                      type="button"
                      onClick={handleExportZip}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium border border-zinc-700 rounded-lg text-zinc-200 hover:bg-zinc-800 whitespace-nowrap shrink-0"
                    >
                      <Archive className="w-3.5 h-3.5" />
                      Download RedTime Fixed ZIP
                    </button>
                    <button
                      type="button"
                      onClick={() => refreshAdmin(adminToken)}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium border border-zinc-700 rounded-lg text-zinc-200 hover:bg-zinc-800 whitespace-nowrap shrink-0"
                    >
                      <RefreshCw className="w-3.5 h-3.5" />
                      Refresh queue
                    </button>
                  </div>
                </div>

                {/* KPI Strip */}
                <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
                  <div className="border border-zinc-800 bg-[#111216] rounded-xl p-4">
                    <span className="text-xs text-zinc-400 block">Total orders</span>
                    <strong className="font-mono tabular-nums text-2xl font-bold text-zinc-50 mt-1 block">
                      {adminDashboard.stats.totalOrders}
                    </strong>
                  </div>
                  <div className="border border-zinc-800 bg-[#111216] rounded-xl p-4">
                    <span className="text-xs text-zinc-400 block">Verified scopes</span>
                    <strong className="font-mono tabular-nums text-2xl font-bold text-zinc-50 mt-1 block">
                      {adminDashboard.stats.verifiedAuthorizations}
                    </strong>
                  </div>
                  <div className="border border-zinc-800 bg-[#111216] rounded-xl p-4">
                    <span className="text-xs text-zinc-400 block">Confirmed payments</span>
                    <strong className="font-mono tabular-nums text-2xl font-bold text-zinc-50 mt-1 block">
                      {adminDashboard.stats.confirmedPayments}
                    </strong>
                  </div>
                  <div className="border border-zinc-800 bg-[#111216] rounded-xl p-4">
                    <span className="text-xs text-zinc-400 block">Confirmed revenue</span>
                    <strong className="font-mono tabular-nums text-2xl font-bold text-red-400 mt-1 block">
                      ${adminDashboard.stats.revenueUsd}
                    </strong>
                  </div>
                </div>

                {/* Admin Section Switcher */}
                <div className="flex flex-wrap items-center gap-1 p-1 bg-[#111216] border border-zinc-800 rounded-lg w-fit">
                  {(
                    [
                      ['queue', 'Orders & AI Audits'],
                      ['allowlist', 'Scope Allowlist'],
                      ['lab', 'Security Lab'],
                      ['add', 'Add Website / Order'],
                      ['audit', 'Audit Log'],
                      ['notifications', 'Notification Outbox'],
                      ['settings', 'Wallet Settings'],
                    ] as Array<[AdminSection, string]>
                  ).map(([key, label]) => (
                    <button
                      key={key}
                      type="button"
                      onClick={() => setAdminSection(key)}
                      className={`px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                        adminSection === key
                          ? 'bg-red-600 text-white'
                          : 'text-zinc-400 hover:text-zinc-200'
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>

                {adminSection === 'allowlist' && (
                  <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
                    <form
                      onSubmit={handleAddAllowlistEntry}
                      className="lg:col-span-5 border border-zinc-800 bg-[#111216] rounded-2xl p-6 space-y-4"
                    >
                      <div>
                        <h2 className="text-lg font-bold text-zinc-50">Add verified scope allowlist rule</h2>
                        <p className="text-xs text-zinc-400 mt-1">
                          External security scans and safe active validation checks fail closed unless the target matches an active allowlist rule. Private, loopback, and metadata IP ranges are always rejected.
                        </p>
                      </div>

                      <div className="grid grid-cols-3 gap-3">
                        <div>
                          <label htmlFor="alw-kind" className="block text-xs font-medium text-zinc-300 mb-1">
                            Rule type
                          </label>
                          <select
                            id="alw-kind"
                            value={allowlistKind}
                            onChange={(e) =>
                              setAllowlistKind(e.target.value as 'domain' | 'ipv4' | 'ipv6' | 'cidr')
                            }
                            className="w-full bg-[#070709] border border-zinc-700 rounded-lg px-2.5 py-2 text-xs text-zinc-100"
                          >
                            <option value="domain">Domain</option>
                            <option value="ipv4">IPv4</option>
                            <option value="ipv6">IPv6</option>
                            <option value="cidr">IPv4 CIDR</option>
                          </select>
                        </div>
                        <div className="col-span-2">
                          <label htmlFor="alw-value" className="block text-xs font-medium text-zinc-300 mb-1">
                            Target domain, IP, or CIDR
                          </label>
                          <input
                            id="alw-value"
                            type="text"
                            required
                            value={allowlistValue}
                            onChange={(e) => setAllowlistValue(e.target.value)}
                            placeholder={
                              allowlistKind === 'domain'
                                ? 'example.com'
                                : allowlistKind === 'cidr'
                                  ? '203.0.113.0/24'
                                  : '203.0.113.10'
                            }
                            className="w-full bg-[#070709] border border-zinc-700 rounded-lg px-3 py-2 text-xs font-mono text-zinc-100"
                          />
                        </div>
                      </div>

                      <div>
                        <label htmlFor="alw-label" className="block text-xs font-medium text-zinc-300 mb-1">
                          Authorization reference label
                        </label>
                        <input
                          id="alw-label"
                          type="text"
                          value={allowlistLabel}
                          onChange={(e) => setAllowlistLabel(e.target.value)}
                          placeholder="Signed Statement of Work #2026-04"
                          className="w-full bg-[#070709] border border-zinc-700 rounded-lg px-3 py-2 text-xs text-zinc-100"
                        />
                      </div>

                      <label className="flex items-center gap-2.5 text-xs text-zinc-300 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={allowlistActiveChecks}
                          onChange={(e) => setAllowlistActiveChecks(e.target.checked)}
                          className="rounded border-zinc-600 bg-[#070709] text-red-600 focus:ring-red-500"
                        />
                        <span>Authorize non-destructive Safe Active Validation probes for this scope</span>
                      </label>

                      <button
                        type="submit"
                        disabled={allowlistBusy}
                        className="px-4 py-2 text-xs font-semibold bg-red-600 text-white rounded-lg hover:bg-red-500 disabled:opacity-50"
                      >
                        {allowlistBusy ? 'Saving...' : 'Save allowlist rule'}
                      </button>
                    </form>

                    <div className="lg:col-span-7 border border-zinc-800 bg-[#111216] rounded-2xl p-6 space-y-4">
                      <div className="flex items-center justify-between gap-2">
                        <h2 className="text-lg font-bold text-zinc-50">
                          Verified Scope Allowlist ({allowlistEntries.length})
                        </h2>
                      </div>
                      {allowlistEntries.length === 0 ? (
                        <p className="text-xs text-zinc-400">
                          No allowlist rules configured yet. Approved client orders populate here automatically, or add a verified domain, public IP, or CIDR block manually.
                        </p>
                      ) : (
                        <div className="space-y-2.5">
                          {allowlistEntries.map((entry) => (
                            <div
                              key={entry.id}
                              className="border border-zinc-800 bg-[#070709] rounded-xl p-3.5 text-xs flex flex-wrap items-center justify-between gap-3"
                            >
                              <div className="space-y-1">
                                <div className="flex flex-wrap items-center gap-2">
                                  <span className="font-mono uppercase text-[10px] px-1.5 py-0.5 border border-zinc-700 rounded text-zinc-300">
                                    {entry.kind}
                                  </span>
                                  <span className="font-mono font-semibold text-zinc-100">{entry.value}</span>
                                  <span className={entry.active ? 'text-emerald-300' : 'text-red-400'}>
                                    {entry.active ? 'Active' : 'Revoked'}
                                  </span>
                                </div>
                                <div className="text-zinc-400">
                                  {entry.label} · Safe active checks:{' '}
                                  <span className={entry.allowSafeActiveChecks ? 'text-zinc-200' : 'text-zinc-500'}>
                                    {entry.allowSafeActiveChecks ? 'Permitted' : 'Passive only'}
                                  </span>
                                </div>
                              </div>
                              <div className="flex flex-wrap items-center gap-2">
                                <button
                                  type="button"
                                  disabled={allowlistBusy}
                                  onClick={() =>
                                    handleToggleAllowlistField(entry.id, { active: !entry.active })
                                  }
                                  className="px-2.5 py-1 border border-zinc-700 rounded-md text-zinc-200 hover:bg-zinc-800"
                                >
                                  {entry.active ? 'Revoke' : 'Reactivate'}
                                </button>
                                <button
                                  type="button"
                                  disabled={allowlistBusy}
                                  onClick={() =>
                                    handleToggleAllowlistField(entry.id, {
                                      allowSafeActiveChecks: !entry.allowSafeActiveChecks,
                                    })
                                  }
                                  className="px-2.5 py-1 border border-zinc-700 rounded-md text-zinc-200 hover:bg-zinc-800"
                                >
                                  {entry.allowSafeActiveChecks ? 'Disable active' : 'Allow active'}
                                </button>
                                <button
                                  type="button"
                                  disabled={allowlistBusy}
                                  onClick={() => handleDeleteAllowlist(entry.id)}
                                  className="p-1.5 border border-red-900/70 text-red-300 rounded-md hover:bg-red-950/40"
                                  aria-label={`Delete allowlist entry ${entry.value}`}
                                >
                                  <Trash2 className="w-3.5 h-3.5" />
                                </button>
                              </div>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  </div>
                )}

                {adminSection === 'lab' && (
                  <div className="space-y-6">
                    <div className="border border-zinc-800 bg-[#111216] rounded-2xl p-6 space-y-2">
                      <div className="flex items-center gap-2 text-red-400 text-xs font-semibold">
                        <FlaskConical className="w-4 h-4" />
                        <span>Isolated Local Security Test Laboratory (127.0.0.1 ephemeral servers)</span>
                      </div>
                      <h2 className="text-xl font-bold text-zinc-50">
                        Live Vulnerable Targets &amp; Remediation Verification Lab
                      </h2>
                      <p className="text-xs text-zinc-400 max-w-3xl leading-relaxed">
                        Start real local HTTP applications intentionally configured with web and API security weaknesses. Execute real Passive ZAP-Baseline and Safe Active Validation scans, switch live server hardening profiles (Vulnerable to Partial to Hardened), and verify per-finding fixes via live re-testing. Public customer order forms continue blocking all localhost and private IP addresses.
                      </p>
                    </div>

                    <div className="grid grid-cols-1 gap-6">
                      {labTargets.map((target) => {
                        const scanRes = labScanResults[target.id];
                        const retestRes = labRetestResults[target.id];
                        const busy = labBusyId === target.id;
                        const selectedMode = labModeDraft[target.id] || 'safe_active_validation';

                        return (
                          <div
                            key={target.id}
                            className="border border-zinc-800 bg-[#111216] rounded-2xl p-6 space-y-5"
                          >
                            <div className="flex flex-wrap items-start justify-between gap-4">
                              <div className="space-y-1">
                                <div className="flex flex-wrap items-center gap-2.5">
                                  <h3 className="text-lg font-bold text-zinc-50">{target.name}</h3>
                                  <span
                                    className={`font-mono text-xs ${
                                      target.running ? 'text-emerald-300' : 'text-zinc-400'
                                    }`}
                                  >
                                    {target.running ? `Running · ${target.url}` : 'Stopped'}
                                  </span>
                                </div>
                                <p className="text-xs text-zinc-400 max-w-3xl">{target.description}</p>
                              </div>

                              <div className="flex flex-wrap items-center gap-2">
                                {!target.running ? (
                                  <button
                                    type="button"
                                    disabled={busy}
                                    onClick={() => handleStartLab(target.id)}
                                    className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold bg-red-600 text-white rounded-lg hover:bg-red-500 disabled:opacity-50"
                                  >
                                    <Play className="w-3.5 h-3.5" />
                                    Start lab server
                                  </button>
                                ) : (
                                  <button
                                    type="button"
                                    disabled={busy}
                                    onClick={() => handleStopLab(target.id)}
                                    className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium border border-zinc-700 text-zinc-200 rounded-lg hover:bg-zinc-800 disabled:opacity-50"
                                  >
                                    <Square className="w-3.5 h-3.5" />
                                    Stop server
                                  </button>
                                )}
                              </div>
                            </div>

                            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs border-t border-zinc-800 pt-4">
                              <div className="space-y-2">
                                <span className="font-semibold text-zinc-200 block">
                                  Live Hardening Profile ({target.profile})
                                </span>
                                <div className="flex flex-wrap gap-2">
                                  {(['vulnerable', 'partial', 'hardened'] as LabPostureProfile[]).map(
                                    (prof) => (
                                      <button
                                        key={prof}
                                        type="button"
                                        disabled={busy}
                                        onClick={() => handleSwitchLabProfile(target.id, prof)}
                                        className={`px-3 py-1.5 rounded-lg border text-xs capitalize transition-colors ${
                                          target.profile === prof
                                            ? 'border-red-500 bg-red-950/30 text-zinc-50 font-semibold'
                                            : 'border-zinc-700 bg-[#070709] text-zinc-300 hover:bg-zinc-800'
                                        }`}
                                      >
                                        {prof}
                                      </button>
                                    ),
                                  )}
                                </div>
                                <ul className="list-disc list-inside text-zinc-400 space-y-0.5 pt-1">
                                  {target.intentionalWeaknesses.map((w, idx) => (
                                    <li key={idx}>{w}</li>
                                  ))}
                                </ul>
                              </div>

                              <div className="space-y-3 border border-zinc-800 bg-[#070709] rounded-xl p-4">
                                <span className="font-semibold text-zinc-200 block">
                                  Execute Live Real Scan &amp; Verification
                                </span>
                                <div className="flex flex-wrap gap-2">
                                  <button
                                    type="button"
                                    onClick={() =>
                                      setLabModeDraft((prev) => ({
                                        ...prev,
                                        [target.id]: 'passive_zap_baseline',
                                      }))
                                    }
                                    className={`px-3 py-1.5 rounded-lg border text-xs ${
                                      selectedMode === 'passive_zap_baseline'
                                        ? 'border-red-500 bg-red-950/30 text-white'
                                        : 'border-zinc-700 text-zinc-300'
                                    }`}
                                  >
                                    Passive ZAP Baseline
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() =>
                                      setLabModeDraft((prev) => ({
                                        ...prev,
                                        [target.id]: 'safe_active_validation',
                                      }))
                                    }
                                    className={`px-3 py-1.5 rounded-lg border text-xs ${
                                      selectedMode === 'safe_active_validation'
                                        ? 'border-red-500 bg-red-950/30 text-white'
                                        : 'border-zinc-700 text-zinc-300'
                                    }`}
                                  >
                                    Passive + Safe Active Validation
                                  </button>
                                </div>
                                <div className="flex flex-wrap items-center gap-2 pt-1">
                                  <button
                                    type="button"
                                    disabled={!target.running || busy}
                                    onClick={() => handleScanLab(target.id)}
                                    className="px-4 py-2 text-xs font-semibold bg-red-600 text-white rounded-lg hover:bg-red-500 disabled:opacity-40"
                                  >
                                    {busy ? 'Running live checks...' : 'Run live lab scan'}
                                  </button>
                                  {scanRes && (
                                    <button
                                      type="button"
                                      disabled={!target.running || busy}
                                      onClick={() => handleRetestLab(target.id)}
                                      className="px-4 py-2 text-xs font-medium border border-zinc-700 text-zinc-100 rounded-lg hover:bg-zinc-800 disabled:opacity-40"
                                    >
                                      Run verification re-test
                                    </button>
                                  )}
                                </div>
                                <p className="text-[11px] text-zinc-500">
                                  Probed endpoints: {target.sampleRoutes.join(', ')}
                                </p>
                              </div>
                            </div>

                            {scanRes && (
                              <div className="border-t border-zinc-800 pt-4 space-y-4">
                                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                                  <span className="font-semibold text-zinc-100">
                                    Evidence-Based Lab Findings ({scanRes.report.findings?.length ?? 0}) · Risk:{' '}
                                    <span className="text-red-400">{scanRes.report.overallRiskRating}</span>
                                  </span>
                                  {scanRes.activeValidation && (
                                    <span className="font-mono text-zinc-400">
                                      {scanRes.activeValidation.totalRequestsMade} active safe probes executed
                                    </span>
                                  )}
                                </div>
                                <p className="text-xs text-zinc-300">{scanRes.report.summary}</p>
                                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                  {(scanRes.report.findings || []).map((f) => (
                                    <div
                                      key={f.id}
                                      className="border border-zinc-800 bg-[#070709] rounded-xl p-3.5 space-y-1.5 text-xs"
                                    >
                                      <div className="flex items-start justify-between gap-2">
                                        <span className="font-semibold text-zinc-100">
                                          <span className="font-mono text-zinc-400 mr-1">{f.id}</span>
                                          {f.title}
                                        </span>
                                        <span
                                          className={`px-2 py-0.5 rounded border text-[10px] font-semibold shrink-0 ${
                                            SEVERITY_STYLE[f.severity] || SEVERITY_STYLE.Info
                                          }`}
                                        >
                                          {f.severity}
                                        </span>
                                      </div>
                                      <div className="text-[11px] text-zinc-400">
                                        {f.affectedComponent} · Confidence: {f.confidence || 'Confirmed'} ·{' '}
                                        {f.verificationStatus || 'Verified'}
                                      </div>
                                      <p className="text-zinc-400">
                                        <strong className="text-zinc-300">Evidence:</strong> {f.evidence}
                                      </p>
                                      <p className="text-zinc-200">
                                        <strong className="text-red-400">Fix:</strong> {f.remediation}
                                      </p>
                                    </div>
                                  ))}
                                </div>
                              </div>
                            )}

                            {retestRes && (
                              <div className="border border-zinc-700 bg-[#070709] rounded-xl p-4 space-y-3 text-xs">
                                <div className="flex flex-wrap items-center justify-between gap-2">
                                  <span className="font-semibold text-zinc-100">
                                    Live Lab Verification Re-Test Outcome:{' '}
                                    <span
                                      className={
                                        retestRes.retest.verificationOutcome === 'all_verified_fixed'
                                          ? 'text-emerald-300'
                                          : retestRes.retest.verificationOutcome === 'partially_fixed'
                                            ? 'text-amber-300'
                                            : 'text-red-400'
                                      }
                                    >
                                      {retestRes.retest.verificationOutcome}
                                    </span>
                                  </span>
                                  <span className="font-mono text-zinc-400">
                                    Resolved: {retestRes.retest.resolvedFindings.length} · Remaining:{' '}
                                    {retestRes.retest.remainingFindings.length}
                                  </span>
                                </div>
                                <p className="text-zinc-300">{retestRes.retest.summary}</p>
                                {retestRes.retest.findingResults && (
                                  <div className="space-y-1 pt-2 border-t border-zinc-800">
                                    {retestRes.retest.findingResults.map((fr) => (
                                      <div
                                        key={`${fr.findingId}-${fr.controlKey}`}
                                        className="flex items-start justify-between gap-2 text-[11px]"
                                      >
                                        <span className="text-zinc-300">
                                          <span className="font-mono text-zinc-500 mr-1">{fr.findingId}</span>
                                          {fr.title} — <span className="text-zinc-400">{fr.evidence}</span>
                                        </span>
                                        <span
                                          className={`font-mono font-semibold uppercase shrink-0 ${
                                            fr.status === 'resolved' ? 'text-emerald-300' : 'text-red-400'
                                          }`}
                                        >
                                          {fr.status}
                                        </span>
                                      </div>
                                    ))}
                                  </div>
                                )}
                              </div>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  </div>
                )}

                {adminSection === 'add' && (
                  <div className="max-w-2xl border border-zinc-800 bg-[#111216] rounded-2xl p-6 space-y-5">
                    <div>
                      <h2 className="text-lg font-bold text-zinc-50">Add authorized website / order</h2>
                      <p className="text-xs text-zinc-400 mt-1">
                        Create an order link directly from the Admin Console and share the Order ID and Access Token with your client.
                      </p>
                    </div>

                    <form onSubmit={handleAdminAddOrder} className="space-y-4">
                      <div>
                        <label htmlFor="admin-add-url" className="block text-xs font-medium text-zinc-300 mb-1.5">
                          Target website URL
                        </label>
                        <input
                          id="admin-add-url"
                          type="text"
                          inputMode="url"
                          required
                          value={adminAddUrl}
                          onChange={(e) => setAdminAddUrl(e.target.value)}
                          placeholder="https://clientdomain.com"
                          className="w-full bg-[#070709] border border-zinc-700 rounded-lg px-3.5 py-2.5 text-sm text-zinc-100 placeholder:text-zinc-500 focus:outline-none focus:border-red-500"
                        />
                      </div>

                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                        <div>
                          <label htmlFor="admin-add-email" className="block text-xs font-medium text-zinc-300 mb-1.5">
                            Client email
                          </label>
                          <input
                            id="admin-add-email"
                            type="email"
                            required
                            value={adminAddEmail}
                            onChange={(e) => setAdminAddEmail(e.target.value)}
                            placeholder="client@example.com"
                            className="w-full bg-[#070709] border border-zinc-700 rounded-lg px-3.5 py-2.5 text-sm text-zinc-100 placeholder:text-zinc-500 focus:outline-none focus:border-red-500"
                          />
                        </div>
                        <div>
                          <label htmlFor="admin-add-name" className="block text-xs font-medium text-zinc-300 mb-1.5">
                            Client name (optional)
                          </label>
                          <input
                            id="admin-add-name"
                            type="text"
                            value={adminAddName}
                            onChange={(e) => setAdminAddName(e.target.value)}
                            placeholder="Client or company"
                            className="w-full bg-[#070709] border border-zinc-700 rounded-lg px-3.5 py-2.5 text-sm text-zinc-100 placeholder:text-zinc-500 focus:outline-none focus:border-red-500"
                          />
                        </div>
                      </div>

                      <div>
                        <label htmlFor="admin-add-auth" className="block text-xs font-medium text-zinc-300 mb-1.5">
                          Authorization &amp; scope note (min 10 characters)
                        </label>
                        <textarea
                          id="admin-add-auth"
                          required
                          minLength={10}
                          rows={3}
                          value={adminAddAuth}
                          onChange={(e) => setAdminAddAuth(e.target.value)}
                          placeholder="Signed authorization contract on file for passive security review."
                          className="w-full bg-[#070709] border border-zinc-700 rounded-lg px-3.5 py-2.5 text-sm text-zinc-100 placeholder:text-zinc-500 focus:outline-none focus:border-red-500"
                        />
                      </div>

                      <div className="space-y-2">
                        <label className="flex items-center gap-2.5 text-xs text-zinc-300 cursor-pointer">
                          <input
                            type="checkbox"
                            checked={adminAddTesting}
                            onChange={(e) => setAdminAddTesting(e.target.checked)}
                            className="rounded border-zinc-600 bg-[#070709] text-red-600 focus:ring-red-500"
                          />
                          <span>Approve explicit written testing scope authorization</span>
                        </label>
                        <label className="flex items-center gap-2.5 text-xs text-zinc-300 cursor-pointer">
                          <input
                            type="checkbox"
                            checked={adminAddOwnership}
                            onChange={(e) => setAdminAddOwnership(e.target.checked)}
                            className="rounded border-zinc-600 bg-[#070709] text-red-600 focus:ring-red-500"
                          />
                          <span>Mark domain ownership manually verified (otherwise require live DNS/.well-known check)</span>
                        </label>
                        <label className="flex items-center gap-2.5 text-xs text-zinc-300 cursor-pointer">
                          <input
                            type="checkbox"
                            checked={adminAddActiveChecks}
                            onChange={(e) => setAdminAddActiveChecks(e.target.checked)}
                            className="rounded border-zinc-600 bg-[#070709] text-red-600 focus:ring-red-500"
                          />
                          <span>Permit Safe Non-Destructive Active Validation probes for this order</span>
                        </label>
                      </div>

                      <button
                        type="submit"
                        disabled={adminAddBusy}
                        className="px-5 py-2.5 text-sm font-semibold bg-red-600 text-white rounded-lg hover:bg-red-500 transition-colors disabled:opacity-50"
                      >
                        {adminAddBusy ? 'Creating...' : 'Create order & generate client link token'}
                      </button>
                    </form>

                    {adminCreatedOrder && (
                      <div className="border border-zinc-700 bg-[#070709] rounded-xl p-4 space-y-2 text-xs">
                        <div className="font-semibold text-zinc-100">
                          Created {adminCreatedOrder.order.id} — share with client:
                        </div>
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-zinc-300 break-all">
                            Token: {adminCreatedOrder.clientToken}
                          </span>
                          <button
                            type="button"
                            onClick={() => copyValue('admin-new-tok', adminCreatedOrder.clientToken)}
                            className="text-red-400 hover:text-red-300 whitespace-nowrap shrink-0"
                          >
                            {copiedField === 'admin-new-tok' ? 'Copied' : 'Copy token'}
                          </button>
                        </div>
                      </div>
                    )}
                  </div>
                )}

                {adminSection === 'queue' && (
                  <div className="space-y-4">
                    {adminDashboard.orders.length === 0 ? (
                      <div className="border border-zinc-800 bg-[#111216] rounded-2xl p-10 text-center text-sm text-zinc-400">
                        No orders submitted yet. Use &ldquo;Add website / order&rdquo; or submit from the Client Portal.
                      </div>
                    ) : (
                      adminDashboard.orders.map((order: OrderView) => {
                        const statusInfo = STATUS_LABELS[order.status];
                        const isModalForOrder = activeAdminModal?.orderId === order.id;
                        const remStatus = order.remediation
                          ? REMEDIATION_STATUS_LABELS[order.remediation.status]
                          : null;

                        return (
                          <div
                            key={order.id}
                            className="border border-zinc-800 bg-[#111216] rounded-2xl p-5 space-y-4"
                          >
                            <div className="flex flex-wrap items-start justify-between gap-4">
                              <div className="space-y-1">
                                <div className="flex flex-wrap items-center gap-2 text-xs text-zinc-400">
                                  <span className="font-mono text-sm font-semibold text-zinc-100">
                                    {order.id}
                                  </span>
                                  <span aria-hidden="true">·</span>
                                  <span className={`font-medium ${statusInfo.colorClass}`}>
                                    {statusInfo.label}
                                  </span>
                                  <span aria-hidden="true">·</span>
                                  <span className="font-mono tabular-nums">${order.amount} USD</span>
                                  <span aria-hidden="true">·</span>
                                  <span>{formatDate(order.created)}</span>
                                </div>
                                {isSafeHttpUrl(order.url) ? (
                                  <a
                                    href={order.url}
                                    target="_blank"
                                    rel="noopener noreferrer"
                                    className="inline-flex items-center gap-1.5 text-sm font-medium text-zinc-100 hover:text-red-400 break-all transition-colors"
                                  >
                                    <span>{order.url}</span>
                                    <ExternalLink className="w-3.5 h-3.5 shrink-0" />
                                  </a>
                                ) : (
                                  <p className="text-sm font-medium text-zinc-100 break-all">{order.url}</p>
                                )}
                                <p className="text-xs text-zinc-400">
                                  Client: {order.email} {order.name ? `(${order.name})` : ''}
                                </p>
                              </div>

                              <div className="text-xs text-right space-y-0.5">
                                <span
                                  className={`inline-flex items-center gap-1 font-medium ${
                                    order.ownershipVerified ? 'text-emerald-300' : 'text-amber-300'
                                  }`}
                                >
                                  <ShieldCheck className="w-3.5 h-3.5" />
                                  {order.ownershipVerified
                                    ? `Ownership verified (${order.ownershipMethod})`
                                    : 'Ownership unverified'}
                                </span>
                                <span
                                  className={`block font-medium ${
                                    order.testingAuthorized ? 'text-emerald-300' : 'text-amber-300'
                                  }`}
                                >
                                  {order.testingAuthorized
                                    ? 'Testing scope authorized'
                                    : 'Testing scope pending'}
                                </span>
                              </div>
                            </div>

                            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs border-t border-zinc-800/80 pt-3">
                              <div className="space-y-1">
                                <span className="text-zinc-400 block">Authorization statement</span>
                                <p className="text-zinc-200 whitespace-pre-wrap">{order.authorization}</p>
                                <p className="font-mono text-zinc-400 break-all">
                                  DNS challenge: {order.verifyToken}
                                </p>
                              </div>
                              <div className="space-y-1">
                                <span className="text-zinc-400 block">USDT TRC20 TXID</span>
                                <p className="font-mono text-zinc-200 break-all">
                                  {order.txid || 'Not submitted yet'}
                                </p>
                                {order.rejectionReason && (
                                  <p className="text-red-300">Rejection reason: {order.rejectionReason}</p>
                                )}
                                {order.auditError && (
                                  <p className="text-red-300">Audit error: {order.auditError}</p>
                                )}
                              </div>
                            </div>

                            <div className="flex flex-wrap items-center gap-2.5 pt-2 border-t border-zinc-800/80">
                              {!order.ownershipVerified && (
                                <button
                                  type="button"
                                  onClick={() => handleCheckOwnership(order.id, { adminToken })}
                                  disabled={busyOrderId === order.id}
                                  className="px-3.5 py-2 text-xs font-medium border border-zinc-700 text-zinc-200 rounded-lg hover:bg-zinc-800 disabled:opacity-40 whitespace-nowrap shrink-0"
                                >
                                  Auto-check DNS / .well-known
                                </button>
                              )}

                              <button
                                type="button"
                                onClick={() =>
                                  setActiveAdminModal({ orderId: order.id, mode: 'verify' })
                                }
                                disabled={
                                  (order.testingAuthorized && order.ownershipVerified) ||
                                  busyOrderId === order.id
                                }
                                className="px-3.5 py-2 text-xs font-medium border border-zinc-700 text-zinc-200 rounded-lg hover:bg-zinc-800 disabled:opacity-40 whitespace-nowrap shrink-0"
                              >
                                {order.testingAuthorized
                                  ? order.ownershipVerified
                                    ? 'Scope & ownership ready'
                                    : 'Approve ownership fallback'
                                  : 'Approve testing scope'}
                              </button>

                              {order.status === 'payment_pending' && (
                                <button
                                  type="button"
                                  onClick={() => handleVerifyOrderTxidOnChain(order.id)}
                                  disabled={busyOrderId === order.id}
                                  className="px-3.5 py-2 text-xs font-medium border border-zinc-700 text-zinc-200 rounded-lg hover:bg-zinc-800 disabled:opacity-40 whitespace-nowrap shrink-0"
                                >
                                  Verify TXID on TRON
                                </button>
                              )}

                              <button
                                type="button"
                                onClick={() => handleConfirmPayment(order.id)}
                                disabled={
                                  order.status !== 'payment_pending' || busyOrderId === order.id
                                }
                                className="px-3.5 py-2 text-xs font-semibold bg-red-600 text-white rounded-lg hover:bg-red-500 disabled:opacity-40 whitespace-nowrap shrink-0"
                              >
                                Confirm payment &amp; run AI audit
                              </button>

                              <button
                                type="button"
                                onClick={() =>
                                  setActiveAdminModal({ orderId: order.id, mode: 'reject' })
                                }
                                disabled={
                                  Boolean(order.paidAt) ||
                                  order.status === 'report_prepared' ||
                                  busyOrderId === order.id
                                }
                                className="px-3.5 py-2 text-xs font-medium border border-red-800/80 text-red-300 rounded-lg hover:bg-red-950/40 disabled:opacity-40 whitespace-nowrap shrink-0"
                              >
                                Reject payment
                              </button>

                              <button
                                type="button"
                                onClick={() =>
                                  setActiveAdminModal({ orderId: order.id, mode: 'report' })
                                }
                                disabled={
                                  !order.paidAt ||
                                  !order.ownershipVerified ||
                                  !order.testingAuthorized ||
                                  busyOrderId === order.id
                                }
                                className="px-3.5 py-2 text-xs font-medium border border-zinc-700 text-zinc-100 rounded-lg hover:bg-zinc-800 disabled:opacity-40 whitespace-nowrap shrink-0"
                              >
                                {order.report ? 'Re-run AI audit' : 'Run AI security audit'}
                              </button>

                              {order.report && order.ownershipVerified && order.testingAuthorized && (
                                <button
                                  type="button"
                                  onClick={() => handleRunRetest(order.id, { adminToken })}
                                  disabled={busyOrderId === order.id}
                                  className="px-3.5 py-2 text-xs font-medium border border-zinc-700 text-zinc-200 rounded-lg hover:bg-zinc-800 disabled:opacity-40 whitespace-nowrap shrink-0"
                                >
                                  Run verification re-test
                                </button>
                              )}
                            </div>

                            {order.remediation && (
                              <div className="border border-zinc-800 bg-[#070709] rounded-xl p-4 space-y-2.5 text-xs">
                                <div className="flex flex-wrap items-center justify-between gap-2">
                                  <span className="font-semibold text-zinc-100">
                                    Paid Remediation ({order.remediation.id}): {order.remediation.packageLabel} ($
                                    {order.remediation.amountUsd})
                                  </span>
                                  {remStatus && (
                                    <span className={remStatus.colorClass}>{remStatus.label}</span>
                                  )}
                                </div>
                                <p className="text-zinc-400">Client notes: {order.remediation.notes}</p>
                                <p className="font-mono text-zinc-300 break-all">
                                  Remediation TXID: {order.remediation.txid || 'Not submitted yet'}
                                </p>
                                {order.remediation.completionSummary && (
                                  <p className="text-zinc-300">
                                    Delivered work: {order.remediation.completionSummary}
                                  </p>
                                )}
                                <div className="flex flex-wrap gap-2 pt-1">
                                  {order.remediation.status === 'payment_pending' && (
                                    <button
                                      type="button"
                                      onClick={() => handleVerifyRemTxidOnChain(order.id)}
                                      disabled={busyOrderId === order.id}
                                      className="px-3 py-1.5 border border-zinc-700 text-zinc-200 rounded-lg hover:bg-zinc-800 disabled:opacity-40"
                                    >
                                      Verify TXID on TRON
                                    </button>
                                  )}
                                  <button
                                    type="button"
                                    onClick={() => handleConfirmRemediationPay(order.id)}
                                    disabled={
                                      order.remediation.status !== 'payment_pending' ||
                                      busyOrderId === order.id
                                    }
                                    className="px-3 py-1.5 font-semibold bg-red-600 text-white rounded-lg disabled:opacity-40"
                                  >
                                    Confirm remediation payment
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => handleRejectRemediationPay(order.id)}
                                    disabled={
                                      Boolean(order.remediation.paidAt) ||
                                      order.remediation.status !== 'payment_pending' ||
                                      busyOrderId === order.id
                                    }
                                    className="px-3 py-1.5 border border-red-800 text-red-300 rounded-lg disabled:opacity-40"
                                  >
                                    Reject remediation TXID
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() =>
                                      setActiveAdminModal({ orderId: order.id, mode: 'complete_rem' })
                                    }
                                    disabled={
                                      order.remediation.status !== 'in_progress' ||
                                      busyOrderId === order.id
                                    }
                                    className="px-3 py-1.5 border border-zinc-700 text-zinc-100 rounded-lg disabled:opacity-40"
                                  >
                                    Mark remediation completed
                                  </button>
                                </div>
                                {order.remediations && order.remediations.length > 1 && (
                                  <div className="pt-2 border-t border-zinc-800/80 space-y-1 text-[11px] text-zinc-400">
                                    <div className="font-semibold text-zinc-300">
                                      Preserved Remediation History ({order.remediations.length} total requests)
                                    </div>
                                    {order.remediations.slice(1).map((prevRem) => (
                                      <div key={prevRem.id} className="font-mono">
                                        {prevRem.id} · {prevRem.status} · ${prevRem.amountUsd} · TXID: {prevRem.txid || 'none'}
                                      </div>
                                    ))}
                                  </div>
                                )}
                              </div>
                            )}

                            {renderFindingsSection(order)}

                            {isModalForOrder && activeAdminModal.mode === 'verify' && (
                              <div className="border border-zinc-700 bg-[#070709] rounded-xl p-4 space-y-3">
                                <p className="text-xs font-medium text-zinc-200">
                                  Approve explicit written testing scope authorization for {order.hostname}.
                                </p>
                                <input
                                  type="text"
                                  value={authNotesDraft[order.id] || ''}
                                  onChange={(e) =>
                                    setAuthNotesDraft((prev) => ({
                                      ...prev,
                                      [order.id]: e.target.value,
                                    }))
                                  }
                                  placeholder="Testing scope & proof note (min 10 chars if also attesting manual ownership)"
                                  className="w-full bg-[#111216] border border-zinc-700 rounded-lg px-3 py-2 text-xs text-zinc-100"
                                />
                                {!order.ownershipVerified && (
                                  <label className="flex items-center gap-2 text-xs text-zinc-300 cursor-pointer">
                                    <input
                                      type="checkbox"
                                      checked={Boolean(confirmOwnershipDraft[order.id])}
                                      onChange={(e) =>
                                        setConfirmOwnershipDraft((prev) => ({
                                          ...prev,
                                          [order.id]: e.target.checked,
                                        }))
                                      }
                                      className="rounded border-zinc-600 bg-[#111216] text-red-600 focus:ring-red-500"
                                    />
                                    <span>Also record manual domain ownership verification (requires 10+ character proof note above)</span>
                                  </label>
                                )}
                                <label className="flex items-center gap-2 text-xs text-zinc-300 cursor-pointer">
                                  <input
                                    type="checkbox"
                                    checked={
                                      confirmActiveChecksDraft[order.id] ??
                                      (order.assessmentMode === 'safe_active_validation')
                                    }
                                    onChange={(e) =>
                                      setConfirmActiveChecksDraft((prev) => ({
                                        ...prev,
                                        [order.id]: e.target.checked,
                                      }))
                                    }
                                    className="rounded border-zinc-600 bg-[#111216] text-red-600 focus:ring-red-500"
                                  />
                                  <span>Authorize Safe Non-Destructive Active Validation checks (CORS, TRACE, config paths, unauthenticated API checks)</span>
                                </label>
                                <div className="flex items-center gap-2">
                                  <button
                                    type="button"
                                    onClick={() => handleVerifyAuthorizationSubmit(order)}
                                    className="px-3.5 py-1.5 text-xs font-semibold bg-red-600 text-white rounded-lg"
                                  >
                                    Approve authorization
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => setActiveAdminModal(null)}
                                    className="px-3.5 py-1.5 text-xs text-zinc-300"
                                  >
                                    Cancel
                                  </button>
                                </div>
                              </div>
                            )}

                            {isModalForOrder && activeAdminModal.mode === 'reject' && (
                              <div className="border border-red-900/70 bg-[#070709] rounded-xl p-4 space-y-3">
                                <p className="text-xs font-medium text-red-200">
                                  Provide a payment rejection reason for {order.id}:
                                </p>
                                <input
                                  type="text"
                                  value={rejectReasonDraft[order.id] || ''}
                                  onChange={(e) =>
                                    setRejectReasonDraft((prev) => ({
                                      ...prev,
                                      [order.id]: e.target.value,
                                    }))
                                  }
                                  placeholder="TXID not found on TRON or insufficient USDT amount"
                                  className="w-full bg-[#111216] border border-zinc-700 rounded-lg px-3 py-2 text-xs text-zinc-100"
                                />
                                <div className="flex items-center gap-2">
                                  <button
                                    type="button"
                                    onClick={() => handleRejectPaymentSubmit(order.id)}
                                    className="px-3.5 py-1.5 text-xs font-semibold bg-red-600 text-white rounded-lg"
                                  >
                                    Confirm rejection
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => setActiveAdminModal(null)}
                                    className="px-3.5 py-1.5 text-xs text-zinc-300"
                                  >
                                    Cancel
                                  </button>
                                </div>
                              </div>
                            )}

                            {isModalForOrder && activeAdminModal.mode === 'report' && (
                              <div className="border border-zinc-700 bg-[#070709] rounded-xl p-4 space-y-3">
                                <p className="text-xs font-medium text-zinc-200">
                                  Execute real passive HTTP/TLS/DNS scan &amp; Gemini AI audit for {order.hostname}:
                                </p>
                                <input
                                  type="text"
                                  inputMode="url"
                                  value={reportLinkDraft[order.id] || ''}
                                  onChange={(e) =>
                                    setReportLinkDraft((prev) => ({
                                      ...prev,
                                      [order.id]: e.target.value,
                                    }))
                                  }
                                  placeholder="Optional external report / reference link (https://...)"
                                  className="w-full bg-[#111216] border border-zinc-700 rounded-lg px-3 py-2 text-xs text-zinc-100"
                                />
                                <textarea
                                  rows={3}
                                  value={reportSummaryDraft[order.id] || ''}
                                  onChange={(e) =>
                                    setReportSummaryDraft((prev) => ({
                                      ...prev,
                                      [order.id]: e.target.value,
                                    }))
                                  }
                                  placeholder="Optional reviewer context passed to Gemini AI..."
                                  className="w-full bg-[#111216] border border-zinc-700 rounded-lg px-3 py-2 text-xs text-zinc-100"
                                />
                                <div className="flex items-center gap-2">
                                  <button
                                    type="button"
                                    onClick={() => handlePrepareReportSubmit(order.id)}
                                    disabled={busyOrderId === order.id}
                                    className="px-3.5 py-1.5 text-xs font-semibold bg-red-600 text-white rounded-lg disabled:opacity-50"
                                  >
                                    {busyOrderId === order.id ? 'Analyzing...' : 'Run AI audit now'}
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => setActiveAdminModal(null)}
                                    className="px-3.5 py-1.5 text-xs text-zinc-300"
                                  >
                                    Cancel
                                  </button>
                                </div>
                              </div>
                            )}

                            {isModalForOrder && activeAdminModal.mode === 'complete_rem' && (
                              <div className="border border-zinc-700 bg-[#070709] rounded-xl p-4 space-y-3">
                                <p className="text-xs font-medium text-zinc-200">
                                  Document completed remediation changes for {order.hostname}:
                                </p>
                                <textarea
                                  rows={3}
                                  value={remCompleteDraft[order.id] || ''}
                                  onChange={(e) =>
                                    setRemCompleteDraft((prev) => ({
                                      ...prev,
                                      [order.id]: e.target.value,
                                    }))
                                  }
                                  placeholder="Configured HSTS, CSP, X-Content-Type-Options, and DMARC policy."
                                  className="w-full bg-[#111216] border border-zinc-700 rounded-lg px-3 py-2 text-xs text-zinc-100"
                                />
                                <div className="flex items-center gap-2">
                                  <button
                                    type="button"
                                    onClick={() => handleCompleteRemediationSubmit(order.id)}
                                    className="px-3.5 py-1.5 text-xs font-semibold bg-red-600 text-white rounded-lg"
                                  >
                                    Mark completed
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => setActiveAdminModal(null)}
                                    className="px-3.5 py-1.5 text-xs text-zinc-300"
                                  >
                                    Cancel
                                  </button>
                                </div>
                              </div>
                            )}
                          </div>
                        );
                      })
                    )}
                  </div>
                )}

                {adminSection === 'audit' && (
                  <div className="border border-zinc-800 bg-[#111216] rounded-2xl overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead className="border-b border-zinc-800 text-zinc-400">
                        <tr>
                          <th className="px-4 py-3 font-medium">Timestamp</th>
                          <th className="px-4 py-3 font-medium">Actor</th>
                          <th className="px-4 py-3 font-medium">Action</th>
                          <th className="px-4 py-3 font-medium">Order</th>
                          <th className="px-4 py-3 font-medium">Detail</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-zinc-800/80">
                        {adminDashboard.auditLog.map((ev) => (
                          <tr key={ev.id} className="hover:bg-zinc-800/30">
                            <td className="px-4 py-2.5 font-mono text-zinc-400 whitespace-nowrap">
                              {formatDate(ev.timestamp)}
                            </td>
                            <td className="px-4 py-2.5 text-zinc-300">{ev.actor}</td>
                            <td className="px-4 py-2.5 font-mono text-red-400">{ev.action}</td>
                            <td className="px-4 py-2.5 font-mono text-zinc-300">{ev.orderId || '—'}</td>
                            <td className="px-4 py-2.5 text-zinc-200">{ev.detail}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}

                {adminSection === 'notifications' && (
                  <div className="border border-zinc-800 bg-[#111216] rounded-2xl p-6 space-y-4">
                    {config.mailConfigured ? (
                      <p className="text-xs text-emerald-200 border border-emerald-900/60 bg-emerald-950/20 rounded-lg p-3">
                        Notification provider is configured via server environment variables. Delivery status for each event appears below.
                      </p>
                    ) : (
                      <p className="text-xs text-amber-200 border border-amber-900/60 bg-amber-950/20 rounded-lg p-3">
                        No external SMTP/Resend or webhook notification provider is configured in this project. Notification events are queued in the SQLite server outbox (`queued_no_mail_provider`).
                      </p>
                    )}
                    {adminDashboard.notifications.length === 0 ? (
                      <p className="text-sm text-zinc-400">No notification events recorded yet.</p>
                    ) : (
                      <div className="space-y-2">
                        {adminDashboard.notifications.map((n) => (
                          <div
                            key={n.id}
                            className="border border-zinc-800 bg-[#070709]/80 rounded-lg p-3 text-xs flex flex-wrap items-center justify-between gap-2"
                          >
                            <div className="space-y-0.5">
                              <div className="font-mono text-zinc-200">
                                {n.orderId} · {n.event} · {n.recipientEmail}
                              </div>
                              <div className="text-zinc-400">{n.note}</div>
                            </div>
                            <span className="font-mono text-amber-300">{n.deliveryState}</span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}

                {adminSection === 'settings' && (
                  <form
                    onSubmit={handleSaveWallet}
                    className="max-w-xl border border-zinc-800 bg-[#111216] rounded-2xl p-6 space-y-4"
                  >
                    <h2 className="text-lg font-bold text-zinc-50">Payment configuration</h2>
                    <div>
                      <label htmlFor="wallet-setting" className="block text-xs font-medium text-zinc-300 mb-1.5">
                        USDT TRC20 receiving wallet address
                      </label>
                      <input
                        id="wallet-setting"
                        type="text"
                        required
                        value={walletDraft}
                        onChange={(e) => setWalletDraft(e.target.value)}
                        placeholder="T..."
                        className="w-full bg-[#070709] border border-zinc-700 rounded-lg px-3.5 py-2.5 text-sm font-mono text-zinc-100 focus:outline-none focus:border-red-500"
                      />
                    </div>
                    <button
                      type="submit"
                      className="px-5 py-2.5 text-sm font-semibold bg-red-600 text-white rounded-lg hover:bg-red-500 transition-colors"
                    >
                      Save wallet address
                    </button>
                  </form>
                )}
              </div>
            )}
          </div>
        )}
      </main>

      <footer className="border-t border-zinc-800/80 py-6">
        <div className="max-w-6xl mx-auto px-6 flex flex-wrap items-center justify-between gap-4 text-xs text-zinc-500">
          <span>WhiteHat Agency · AI-Assisted Authorized Security Audits</span>
          <span>Safe passive inspection strictly limited to verified authorized domains.</span>
        </div>
      </footer>
    </div>
  );
}
