import {
  createPublicClient,
  decodeEventLog,
  getAddress,
  http,
  parseAbiItem,
  type AbiEvent,
  type Address,
  type Hex,
} from 'viem';
import type { MonitoringRuleType } from '@chainrelease/shared';
import { withRpcRetry } from './proxy-detector';
import { createSafeRpcFetch, type RpcUrlValidationOptions } from './rpc-security';

export const UPGRADED_EVENT = parseAbiItem('event Upgraded(address indexed implementation)');
export const OWNERSHIP_TRANSFERRED_EVENT = parseAbiItem(
  'event OwnershipTransferred(address indexed previousOwner, address indexed newOwner)',
);
export const ROLE_GRANTED_EVENT = parseAbiItem(
  'event RoleGranted(bytes32 indexed role, address indexed account, address indexed sender)',
);
export const ROLE_REVOKED_EVENT = parseAbiItem(
  'event RoleRevoked(bytes32 indexed role, address indexed account, address indexed sender)',
);

export const MONITORED_EVENT_ITEMS = [
  UPGRADED_EVENT,
  OWNERSHIP_TRANSFERRED_EVENT,
  ROLE_GRANTED_EVENT,
  ROLE_REVOKED_EVENT,
] as const;

export interface DecodedEvmMonitoringEvent {
  eventName: string;
  ruleType: MonitoringRuleType;
  txHash: Hex;
  blockNumber: number;
  blockHash?: Hex;
  logIndex: number;
  contractAddress: Address;
  actorAddress: Address;
  newImplementation?: Address;
  previousOwner?: Address;
  newOwner?: Address;
  roleHex?: Hex;
  accountAddress?: Address;
  customArgs?: Record<string, string>;
}

export interface FetchMonitoringLogsOptions {
  rpcUrl: string;
  contractAddress: string;
  lastCheckedBlock: number;
  lastCheckedBlockHash?: string | null;
  confirmations?: number;
  maxBlockRange?: number;
  reorgLookbackBlocks?: number;
  initialLookbackBlocks?: number;
  customEventSignatures?: string[];
  validationOptions?: RpcUrlValidationOptions;
}

export interface FetchMonitoringLogsResult {
  fromBlock: number;
  toBlock: number;
  toBlockHash: Hex | null;
  currentBlock: number;
  confirmations: number;
  reorgDetected: boolean;
  reorgPreviousBlockHash?: string | null;
  reorgCurrentBlockHash?: string | null;
  events: DecodedEvmMonitoringEvent[];
}

function serializeArgValue(val: unknown): string {
  if (typeof val === 'bigint') return val.toString();
  if (Array.isArray(val)) return JSON.stringify(val.map(serializeArgValue));
  if (val && typeof val === 'object') {
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(val)) {
      out[k] = serializeArgValue(v);
    }
    return JSON.stringify(out);
  }
  return String(val ?? '');
}

function parseCustomEventItems(signatures?: string[]): AbiEvent[] {
  if (!signatures || signatures.length === 0) return [];
  const parsed: AbiEvent[] = [];
  for (const raw of signatures) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const normalized = trimmed.startsWith('event ') ? trimmed : `event ${trimmed}`;
    try {
      const item = parseAbiItem(normalized);
      if (item && item.type === 'event') {
        parsed.push(item as AbiEvent);
      }
    } catch {
      // Skip invalid signature safely
    }
  }
  return parsed;
}

export async function fetchContractMonitoringLogs(
  options: FetchMonitoringLogsOptions,
): Promise<FetchMonitoringLogsResult> {
  const maxBlockRange = Math.max(1, options.maxBlockRange ?? 2000);
  const reorgLookback = Math.max(0, options.reorgLookbackBlocks ?? 6);
  const initialLookback = Math.max(0, options.initialLookbackBlocks ?? 100);
  const confirmations = Math.max(0, options.confirmations ?? 0);

  const client = createPublicClient({
    transport: http(options.rpcUrl, {
      timeout: 5000,
      retryCount: 0,
      fetchFn: createSafeRpcFetch(options.validationOptions),
    }),
  });

  const currentBlockBig = await withRpcRetry(() => client.getBlockNumber(), 2, 200);
  const currentBlock = Number(currentBlockBig);
  const safeHeadBlock = Math.max(0, currentBlock - confirmations);

  // Detect chain reorganization by verifying the hash of lastCheckedBlock (if known)
  let reorgDetected = false;
  let reorgCurrentBlockHash: string | null = null;
  if (
    options.lastCheckedBlock > 0 &&
    options.lastCheckedBlock <= currentBlock &&
    options.lastCheckedBlockHash
  ) {
    try {
      const prevBlock = await withRpcRetry(
        () => client.getBlock({ blockNumber: BigInt(options.lastCheckedBlock) }),
        1,
        150,
      );
      if (prevBlock?.hash) {
        reorgCurrentBlockHash = prevBlock.hash;
        if (prevBlock.hash.toLowerCase() !== options.lastCheckedBlockHash.toLowerCase()) {
          reorgDetected = true;
        }
      }
    } catch {
      // Non-fatal if node does not serve eth_getBlockByNumber for historical block
    }
  }

  const effectiveLookback = reorgDetected ? Math.max(reorgLookback, 12) : reorgLookback;
  const fromBlock =
    options.lastCheckedBlock > 0
      ? Math.max(0, options.lastCheckedBlock - effectiveLookback)
      : Math.max(0, safeHeadBlock - initialLookback);

  if (fromBlock > safeHeadBlock) {
    return {
      fromBlock,
      toBlock: options.lastCheckedBlock,
      toBlockHash: (options.lastCheckedBlockHash as Hex | null) ?? null,
      currentBlock,
      confirmations,
      reorgDetected,
      reorgPreviousBlockHash: options.lastCheckedBlockHash ?? null,
      reorgCurrentBlockHash,
      events: [],
    };
  }

  const targetAddress = getAddress(options.contractAddress) as Address;
  const customEvents = parseCustomEventItems(options.customEventSignatures);
  const allEventItems: AbiEvent[] = [...MONITORED_EVENT_ITEMS, ...customEvents];
  const events: DecodedEvmMonitoringEvent[] = [];

  for (let start = fromBlock; start <= safeHeadBlock; start += maxBlockRange) {
    const end = Math.min(safeHeadBlock, start + maxBlockRange - 1);
    const rawLogs = await withRpcRetry(
      () =>
        client.getLogs({
          address: targetAddress,
          events: allEventItems,
          fromBlock: BigInt(start),
          toBlock: BigInt(end),
        }),
      3,
      250,
    );

    for (const log of rawLogs) {
      // Skip logs explicitly marked removed due to a chain reorganization
      if (log.removed) continue;
      if (!log.transactionHash || log.blockNumber === null || log.logIndex === null) {
        continue;
      }
      try {
        const decoded = decodeEventLog({
          abi: allEventItems,
          data: log.data,
          topics: log.topics as [Hex, ...Hex[]],
        });

        const base = {
          txHash: log.transactionHash,
          blockNumber: Number(log.blockNumber),
          blockHash: (log.blockHash ?? undefined) as Hex | undefined,
          logIndex: Number(log.logIndex),
          contractAddress: getAddress(log.address) as Address,
        };

        const argsRecord = (decoded.args ?? {}) as Record<string, unknown>;

        if (decoded.eventName === 'Upgraded' && typeof argsRecord.implementation === 'string') {
          const impl = getAddress(argsRecord.implementation) as Address;
          events.push({
            ...base,
            eventName: 'Upgraded',
            ruleType: 'proxy_upgrade',
            actorAddress: targetAddress,
            newImplementation: impl,
          });
        } else if (
          decoded.eventName === 'OwnershipTransferred' &&
          typeof argsRecord.previousOwner === 'string' &&
          typeof argsRecord.newOwner === 'string'
        ) {
          const prevOwner = getAddress(argsRecord.previousOwner) as Address;
          const newOwner = getAddress(argsRecord.newOwner) as Address;
          events.push({
            ...base,
            eventName: 'OwnershipTransferred',
            ruleType: 'ownership_transfer',
            actorAddress: prevOwner,
            previousOwner: prevOwner,
            newOwner,
          });
        } else if (
          decoded.eventName === 'RoleGranted' &&
          typeof argsRecord.sender === 'string' &&
          typeof argsRecord.account === 'string'
        ) {
          const sender = getAddress(argsRecord.sender) as Address;
          const account = getAddress(argsRecord.account) as Address;
          events.push({
            ...base,
            eventName: 'RoleGranted',
            ruleType: 'role_change',
            actorAddress: sender,
            roleHex: argsRecord.role as Hex,
            accountAddress: account,
          });
        } else if (
          decoded.eventName === 'RoleRevoked' &&
          typeof argsRecord.sender === 'string' &&
          typeof argsRecord.account === 'string'
        ) {
          const sender = getAddress(argsRecord.sender) as Address;
          const account = getAddress(argsRecord.account) as Address;
          events.push({
            ...base,
            eventName: 'RoleRevoked',
            ruleType: 'role_change',
            actorAddress: sender,
            roleHex: argsRecord.role as Hex,
            accountAddress: account,
          });
        } else if (decoded.eventName) {
          const customArgs: Record<string, string> = {};
          for (const [k, v] of Object.entries(argsRecord)) {
            customArgs[k] = serializeArgValue(v);
          }
          events.push({
            ...base,
            eventName: decoded.eventName,
            ruleType: 'contract_event',
            actorAddress: targetAddress,
            customArgs,
          });
        }
      } catch {
        // Ignore unrelated logs that do not match the monitored event signatures
      }
    }
  }

  // Record the canonical block hash of safeHeadBlock for reorg detection on the next poll
  let toBlockHash: Hex | null = null;
  if (safeHeadBlock > 0) {
    try {
      const headBlock = await withRpcRetry(
        () => client.getBlock({ blockNumber: BigInt(safeHeadBlock) }),
        1,
        150,
      );
      if (headBlock?.hash) {
        toBlockHash = headBlock.hash;
      }
    } catch {
      // Non-fatal if minimal RPC does not implement eth_getBlockByNumber
    }
  }

  return {
    fromBlock,
    toBlock: safeHeadBlock,
    toBlockHash,
    currentBlock,
    confirmations,
    reorgDetected,
    reorgPreviousBlockHash: options.lastCheckedBlockHash ?? null,
    reorgCurrentBlockHash,
    events,
  };
}
