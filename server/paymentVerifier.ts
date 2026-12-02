import {
  sanitizeSingleLineText,
  tronBase58ToHex,
  tronHexToBase58,
  validateTronAddress,
  validateTxid,
} from './security.ts';
import type { PaymentVerificationRecord } from './store.ts';

const TRANSFER_TOPIC = 'ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
const MAINNET_USDT_CONTRACT = 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t';

export type TronNetwork = 'mainnet' | 'nile' | 'shasta';

export function getTronConfig(env: NodeJS.ProcessEnv = process.env): {
  autoVerifyEnabled: boolean;
  network: TronNetwork;
  baseUrl: string;
  apiKeyConfigured: boolean;
  usdtContract: string;
} {
  const networkRaw = (env.TRON_NETWORK || 'mainnet').trim().toLowerCase();
  const network: TronNetwork =
    networkRaw === 'nile' ? 'nile' : networkRaw === 'shasta' ? 'shasta' : 'mainnet';

  const defaultBaseUrl =
    network === 'nile'
      ? 'https://nile.trongrid.io'
      : network === 'shasta'
        ? 'https://api.shasta.trongrid.io'
        : 'https://api.trongrid.io';

  const baseUrl = (env.TRONGRID_BASE_URL || defaultBaseUrl).trim().replace(/\/+$/, '');
  const apiKey = (env.TRONGRID_API_KEY || '').trim();
  const customContract = (env.TRON_USDT_CONTRACT || '').trim();
  const usdtContract =
    customContract && validateTronAddress(customContract) ? customContract : MAINNET_USDT_CONTRACT;

  return {
    autoVerifyEnabled: (env.TRON_AUTO_VERIFY || '').trim().toLowerCase() === 'true',
    network,
    baseUrl,
    apiKeyConfigured: apiKey.length > 0,
    usdtContract,
  };
}

export type BlockchainVerifyResult =
  | { status: 'verified'; verification: PaymentVerificationRecord }
  | { status: 'rejected'; reason: string; verification: PaymentVerificationRecord }
  | { status: 'pending_confirmation'; reason: string }
  | { status: 'unavailable'; reason: string };

interface TronTransactionResponse {
  txID?: string;
  ret?: Array<{ contractRet?: string }>;
  raw_data?: {
    timestamp?: number;
  };
}

interface TronTransactionInfoLog {
  address?: string;
  topics?: string[];
  data?: string;
}

interface TronTransactionInfoResponse {
  id?: string;
  blockNumber?: number;
  blockTimeStamp?: number;
  receipt?: {
    result?: string;
  };
  log?: TronTransactionInfoLog[];
}

function normalizeContractHex41(rawHex: string): string | null {
  const clean = rawHex.trim().toLowerCase().replace(/^0x/, '');
  if (clean.length === 42 && clean.startsWith('41') && /^[0-9a-f]+$/.test(clean)) {
    return clean;
  }
  if (clean.length === 40 && /^[0-9a-f]+$/.test(clean)) {
    return `41${clean}`;
  }
  return null;
}

function topicAddressToHex41(topicHex: string): string | null {
  const clean = topicHex.trim().toLowerCase().replace(/^0x/, '');
  if (clean.length < 40 || !/^[0-9a-f]+$/.test(clean)) return null;
  return `41${clean.slice(-40)}`;
}

function parseUint256Data(dataHex: string | undefined): bigint | null {
  if (!dataHex || typeof dataHex !== 'string') return null;
  const clean = dataHex.trim().toLowerCase().replace(/^0x/, '');
  if (!clean || !/^[0-9a-f]+$/.test(clean)) return null;
  return BigInt(`0x${clean}`);
}

export async function verifyTronTrc20Payment(params: {
  txid: string;
  expectedWallet: string;
  expectedAmountUsd: number;
  fetchFn?: typeof fetch;
  env?: NodeJS.ProcessEnv;
}): Promise<BlockchainVerifyResult> {
  const env = params.env || process.env;
  const cfg = getTronConfig(env);
  const fetchFn = params.fetchFn || fetch;

  const cleanTxid = params.txid.trim().toLowerCase();
  if (!validateTxid(cleanTxid)) {
    return {
      status: 'rejected',
      reason: 'Invalid 64-character TRON TXID format.',
      verification: {
        method: 'blockchain_auto',
        verifiedAt: new Date().toISOString(),
        network: `TRON ${cfg.network}`,
        contractAddress: cfg.usdtContract,
        recipientAddress: null,
        amountUsdt: null,
        confirmedOnChain: false,
        blockNumber: null,
        detail: 'Invalid TXID format.',
      },
    };
  }

  const expectedWalletHex = tronBase58ToHex(params.expectedWallet);
  const expectedContractHex = tronBase58ToHex(cfg.usdtContract);
  if (!expectedWalletHex || !expectedContractHex) {
    return {
      status: 'unavailable',
      reason: 'Server TRON wallet or USDT contract configuration is invalid.',
    };
  }

  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    Accept: 'application/json',
  };
  const apiKey = (env.TRONGRID_API_KEY || '').trim();
  if (apiKey) {
    headers['TRON-PRO-API-KEY'] = apiKey;
  }

  const postTron = async <T>(endpoint: string, payload: Record<string, unknown>): Promise<T> => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10_000);
    try {
      const response = await fetchFn(`${cfg.baseUrl}${endpoint}`, {
        method: 'POST',
        headers,
        body: JSON.stringify(payload),
        signal: controller.signal,
      });
      if (!response.ok) {
        throw new Error(`TronGrid HTTP ${response.status}`);
      }
      return (await response.json()) as T;
    } finally {
      clearTimeout(timer);
    }
  };

  let txData: TronTransactionResponse;
  let txInfo: TronTransactionInfoResponse;
  try {
    [txData, txInfo] = await Promise.all([
      postTron<TronTransactionResponse>('/wallet/gettransactionbyid', { value: cleanTxid }),
      postTron<TronTransactionInfoResponse>('/wallet/gettransactioninfobyid', { value: cleanTxid }),
    ]);
  } catch (err) {
    return {
      status: 'unavailable',
      reason: `TRON blockchain lookup failed (${sanitizeSingleLineText(
        err instanceof Error ? err.message : 'network error',
        120,
      )}). Manual admin verification required.`,
    };
  }

  if (!txData || !txData.txID) {
    return {
      status: 'rejected',
      reason: `TXID ${cleanTxid.slice(0, 12)}... was not found on TRON ${cfg.network}.`,
      verification: {
        method: 'blockchain_auto',
        verifiedAt: new Date().toISOString(),
        network: `TRON ${cfg.network}`,
        contractAddress: cfg.usdtContract,
        recipientAddress: null,
        amountUsdt: null,
        confirmedOnChain: false,
        blockNumber: null,
        detail: 'Transaction not found on TRON node.',
      },
    };
  }

  const contractRet = txData.ret?.[0]?.contractRet || 'UNKNOWN';
  if (contractRet !== 'SUCCESS') {
    return {
      status: 'rejected',
      reason: `On-chain TRON execution failed with status "${contractRet}".`,
      verification: {
        method: 'blockchain_auto',
        verifiedAt: new Date().toISOString(),
        network: `TRON ${cfg.network}`,
        contractAddress: cfg.usdtContract,
        recipientAddress: null,
        amountUsdt: null,
        confirmedOnChain: true,
        blockNumber: typeof txInfo?.blockNumber === 'number' ? txInfo.blockNumber : null,
        detail: `Transaction contractRet=${contractRet}`,
      },
    };
  }

  if (!txInfo || typeof txInfo.blockNumber !== 'number' || txInfo.blockNumber <= 0) {
    return {
      status: 'pending_confirmation',
      reason: 'Transaction is broadcast on TRON but not yet finalized in a confirmed block.',
    };
  }

  const receiptResult = txInfo.receipt?.result;
  if (receiptResult && receiptResult !== 'SUCCESS') {
    return {
      status: 'rejected',
      reason: `TRC20 smart contract receipt failed (${receiptResult}).`,
      verification: {
        method: 'blockchain_auto',
        verifiedAt: new Date().toISOString(),
        network: `TRON ${cfg.network}`,
        contractAddress: cfg.usdtContract,
        recipientAddress: null,
        amountUsdt: null,
        confirmedOnChain: true,
        blockNumber: txInfo.blockNumber,
        detail: `Contract receipt result=${receiptResult}`,
      },
    };
  }

  const logs = Array.isArray(txInfo.log) ? txInfo.log : [];
  const requiredMicroUsdt = BigInt(Math.round(params.expectedAmountUsd * 1_000_000));

  let matchedWrongRecipient: { toBase58: string; amountUsdt: number } | null = null;
  let matchedUnderpaid: { toBase58: string; amountUsdt: number } | null = null;

  for (const log of logs) {
    const logContractHex = log.address ? normalizeContractHex41(log.address) : null;
    if (!logContractHex || logContractHex !== expectedContractHex) {
      continue;
    }

    const topics = Array.isArray(log.topics) ? log.topics : [];
    const topic0 = (topics[0] || '').toLowerCase().replace(/^0x/, '');
    if (topic0 !== TRANSFER_TOPIC || topics.length < 3) {
      continue;
    }

    const toHex = topicAddressToHex41(topics[2]);
    const rawAmount = parseUint256Data(log.data);
    if (!toHex || rawAmount === null) continue;

    const toBase58 = tronHexToBase58(toHex) || toHex;
    const amountUsdt = Number(rawAmount) / 1_000_000;

    if (toHex !== expectedWalletHex) {
      matchedWrongRecipient = { toBase58, amountUsdt };
      continue;
    }

    if (rawAmount < requiredMicroUsdt) {
      matchedUnderpaid = { toBase58, amountUsdt };
      continue;
    }

    return {
      status: 'verified',
      verification: {
        method: 'blockchain_auto',
        verifiedAt: new Date().toISOString(),
        network: `TRON ${cfg.network}`,
        contractAddress: cfg.usdtContract,
        recipientAddress: toBase58,
        amountUsdt,
        confirmedOnChain: true,
        blockNumber: txInfo.blockNumber,
        detail: `Verified ${amountUsdt.toFixed(2)} USDT TRC20 transfer to ${toBase58} in block #${txInfo.blockNumber}.`,
      },
    };
  }

  if (matchedUnderpaid) {
    return {
      status: 'rejected',
      reason: `USDT TRC20 transfer amount ($${matchedUnderpaid.amountUsdt.toFixed(2)}) is less than required $${params.expectedAmountUsd.toFixed(2)}.`,
      verification: {
        method: 'blockchain_auto',
        verifiedAt: new Date().toISOString(),
        network: `TRON ${cfg.network}`,
        contractAddress: cfg.usdtContract,
        recipientAddress: matchedUnderpaid.toBase58,
        amountUsdt: matchedUnderpaid.amountUsdt,
        confirmedOnChain: true,
        blockNumber: txInfo.blockNumber,
        detail: `Underpaid: received ${matchedUnderpaid.amountUsdt.toFixed(2)} USDT instead of $${params.expectedAmountUsd}.`,
      },
    };
  }

  if (matchedWrongRecipient) {
    return {
      status: 'rejected',
      reason: `USDT TRC20 transfer went to ${matchedWrongRecipient.toBase58}, not configured wallet ${params.expectedWallet}.`,
      verification: {
        method: 'blockchain_auto',
        verifiedAt: new Date().toISOString(),
        network: `TRON ${cfg.network}`,
        contractAddress: cfg.usdtContract,
        recipientAddress: matchedWrongRecipient.toBase58,
        amountUsdt: matchedWrongRecipient.amountUsdt,
        confirmedOnChain: true,
        blockNumber: txInfo.blockNumber,
        detail: `Wrong recipient wallet (${matchedWrongRecipient.toBase58}).`,
      },
    };
  }

  return {
    status: 'rejected',
    reason: `No USDT TRC20 Transfer event for contract ${cfg.usdtContract} was found in transaction ${cleanTxid.slice(0, 12)}...`,
    verification: {
      method: 'blockchain_auto',
      verifiedAt: new Date().toISOString(),
      network: `TRON ${cfg.network}`,
      contractAddress: cfg.usdtContract,
      recipientAddress: null,
      amountUsdt: null,
      confirmedOnChain: true,
      blockNumber: txInfo.blockNumber,
      detail: 'No matching USDT TRC20 Transfer event found in TX logs.',
    },
  };
}
