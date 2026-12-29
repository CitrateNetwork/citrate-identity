/**
 * AttestorRegistry (citrate-chain main, bytes-digest ABI) for the attestor client: reads over
 * JSON-RPC (viem), writes as ERC-4337 v0.7 UserOps from the attestor's hybrid PQAccount
 * (role:InitialAttestor), paymaster-sponsored through citrate-bundler (`../sbt/attestor-op.ts`).
 * The registry authorises `commit` / `revoke` by msg.sender, which is the PQAccount executing
 * `execute(registry, 0, commit|revoke(scope, bytes[] commitments, bytes newRoot))`.
 *
 * - Every send is simulated first as an eth_call from the attestor account, so a deterministic
 *   revert comes back by name without spending sponsored gas.
 * - Root posts use ONE EntryPoint nonce lane ({@link REGISTRY_NONCE_KEY}): each root builds on
 *   the previous one, so they are sequential by construction, and they never share a lane with
 *   the fallback mint (whose lanes are keyed by person tag).
 * - Before every send the RPC's chain id is checked against the configured one.
 * - The UserOp receipt decides mined / reverted; a timeout is `unknown` (the client then reads
 *   the registry's logs and state to decide whether the batch landed).
 *
 * Sources of truth: contracts/src/identity/AttestorRegistry.sol, contracts/src/aa/pq/PQAccount.sol,
 * lib/account-abstraction v0.7 EntryPoint (citrate-chain), citrate-bundler sponsor (#16, #18).
 */

import {
  BaseError,
  ContractFunctionRevertedError,
  encodeFunctionData,
  getAddress,
  keccak256,
  parseAbi,
  toHex,
  type Address,
  type Hex,
  type PublicClient,
} from 'viem';

import type { AttestorKeyBackend } from '../sbt/attestor-key.js';
import { sendAttestorOp, type AttestorOpConfig } from '../sbt/attestor-op.js';
import { networkFees } from '../sbt/sponsored-op.js';
import type { UserOpTransport } from '../sbt/chain.js';
import { ACCOUNT_EXECUTE_ABI } from '../sbt/userop.js';
import type {
  AttestorRegistryPort,
  RegistryCall,
  RegistryRevert,
  Scope,
  SubmitOutcome,
  TreeEvent,
  TreeState,
  UnknownCode,
} from './registry-port.js';

export const ATTESTOR_REGISTRY_ABI = parseAbi([
  'function commit(uint8 scope, bytes[] commitments, bytes newRoot)',
  'function revoke(uint8 scope, bytes[] commitments, bytes newRoot)',
  'function isActive(address attestor) view returns (bool)',
  'function hasScope(address attestor, uint8 scope) view returns (bool)',
  'function commitmentRoot(address attestor, uint8 scope) view returns (bytes)',
  'function commitmentCount(address attestor, uint8 scope) view returns (uint256)',
  'function commitmentLog(address attestor, uint8 scope) view returns (bytes32)',
  'function revocationCount(address attestor, uint8 scope) view returns (uint256)',
  'function revocationLog(address attestor, uint8 scope) view returns (bytes32)',
  'function rootStatus(address attestor, uint8 credScope, bytes root) view returns (bool known, uint64 supersededAt)',
  'event CommitmentsAdded(address indexed attestor, uint8 indexed scope, uint256 firstIndex, bytes[] commitments, bytes newRoot, bytes32 log)',
  'event CommitmentsRevoked(address indexed attestor, uint8 indexed scope, bytes[] commitments, bytes newRoot, bytes32 revLog)',
  'error InvalidScope()',
  'error InvalidFieldElement()',
  'error EmptyBatch()',
  'error NotActiveAttestor(address attestor)',
  'error AttestorFrozen(address attestor)',
  'error OutOfScope(address attestor, uint8 scope)',
  'error AlreadyCommitted(bytes commitment)',
  'error UnknownCommitment(bytes commitment)',
  'error AlreadyRevoked(bytes commitment)',
  'error RootAlreadyUsed(bytes root)',
  'error NonzeroEmptyRoot(bytes root)',
  'error NotSealed()',
  'error ContractPaused(address target)',
]);

/** EntryPoint v0.7 nonce key of the root-post lane: the top 192 bits of keccak256 of its label. */
export const REGISTRY_NONCE_KEY = BigInt(keccak256(toHex('citrate-identity/attestor-registry/v1'))) >> 64n;

const ENTRY_POINT_NONCE_ABI = parseAbi(['function getNonce(address sender, uint192 key) view returns (uint256)']);

const KNOWN_REVERTS: ReadonlySet<string> = new Set<RegistryRevert>([
  'NotActiveAttestor',
  'AttestorFrozen',
  'OutOfScope',
  'InvalidScope',
  'InvalidFieldElement',
  'EmptyBatch',
  'AlreadyCommitted',
  'UnknownCommitment',
  'AlreadyRevoked',
  'RootAlreadyUsed',
  'NonzeroEmptyRoot',
  'NotSealed',
  'ContractPaused',
]);

export class AttestorConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AttestorConfigError';
  }
}

/**
 * Most blocks one eth_getLogs request may cover. A Citrate node refuses a range over 1,000
 * heights with -32005 (citrate-chain core/api canonical_logs::MAX_LOG_BLOCK_RANGE), which viem
 * reports as "Request exceeds defined limit."; a 10,000-block page refused every boot sync
 * (identity live 2026-12-13, chain at ~130k).
 */
export const MAX_LOG_SPAN = 1_000n;
/** Smallest eth_getLogs block span adaptive paging will shrink to before giving up. */
export const MIN_LOG_SPAN = 1n;
const GROW_SPAN_AFTER_OK = 2;

/** True when an eth_getLogs error looks like a gateway timeout / 504 / range-limit failure. */
export function isRetryableLogSpanError(err: unknown): boolean {
  let cur: unknown = err;
  for (let depth = 0; depth < 6 && cur != null; depth++) {
    if (typeof cur === 'object') {
      const obj = cur as { status?: unknown; code?: unknown; shortMessage?: unknown; details?: unknown; message?: unknown; cause?: unknown };
      if (obj.status === 504 || obj.status === 502 || obj.status === 408 || obj.status === 429) return true;
      for (const field of [obj.shortMessage, obj.details, obj.message]) {
        if (typeof field === 'string' && /\b(504|502|408|429)\b|gateway time-?out|timed?\s*out|timeout|etimedout|econnreset|socket hang up|request exceeds defined limit|response.*too large|query returned more than/i.test(field)) {
          return true;
        }
      }
      cur = obj.cause;
    } else if (typeof cur === 'string') {
      return /\b(504|502|408|429)\b|gateway time-?out|timed?\s*out|timeout|etimedout|econnreset|socket hang up|request exceeds defined limit|response.*too large|query returned more than/i.test(cur);
    } else {
      break;
    }
  }
  return false;
}

export interface RegistryUserOpConfig extends AttestorOpConfig {
  registry: Address;
  /** First block to read registry events from (the genesis: 0). */
  fromBlock: bigint;
  /** Block span per eth_getLogs request (default and ceiling: {@link MAX_LOG_SPAN}). */
  logSpan?: bigint;
  /** Smallest block span adaptive paging shrinks to on 504/timeout (default: {@link MIN_LOG_SPAN}). */
  minLogSpan?: bigint;
  /** Stops a history read between pages (the boot cap, STARK_ATTESTOR_SYNC_MAX_SEC). */
  signal?: AbortSignal;
  /** Called after each history page with the last block read and the head being read to. */
  onHistoryProgress?: (read: bigint, head: bigint) => void;
  /** How long to wait for a UserOp receipt before reporting `unknown`. */
  receiptTimeoutMs?: number;
  receiptPollMs?: number;
}

export function userOpAttestorRegistry(
  cfg: RegistryUserOpConfig,
  deps: {
    client: PublicClient;
    transport: UserOpTransport;
    key: AttestorKeyBackend;
    sleep?: (ms: number) => Promise<void>;
    now?: () => number;
  },
): AttestorRegistryPort {
  const { client: pub, transport, key } = deps;
  const sleep = deps.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const now = deps.now ?? Date.now;
  const address = getAddress(cfg.registry);
  const attestor = getAddress(cfg.attestor);
  const span = cfg.logSpan ?? MAX_LOG_SPAN;
  if (span < 1n || span > MAX_LOG_SPAN) throw new AttestorConfigError(`logSpan must be 1..${MAX_LOG_SPAN}`);
  const minSpan = cfg.minLogSpan ?? MIN_LOG_SPAN;
  if (minSpan < 1n || minSpan > span) throw new AttestorConfigError(`minLogSpan must be 1..${span}`);
  const read = <T>(functionName: string, args: readonly unknown[], blockNumber?: bigint) =>
    pub.readContract({ address, abi: ATTESTOR_REGISTRY_ABI, functionName, args, ...(blockNumber !== undefined ? { blockNumber } : {}) } as never) as Promise<T>;
  const chain = {
    getNonce: (sender: Address, k: bigint) =>
      pub.readContract({ address: getAddress(cfg.entryPoint), abi: ENTRY_POINT_NONCE_ABI, functionName: 'getNonce', args: [sender, k] }),
    fees: () => networkFees(pub),
  };

  const callOf = (call: RegistryCall) =>
    ({
      address,
      abi: ATTESTOR_REGISTRY_ABI,
      functionName: call.fn,
      args: [call.scope, call.commitments, call.newRoot],
      account: attestor,
    }) as const;

  async function simulate(call: RegistryCall, blockNumber?: bigint): Promise<RegistryRevert | 'ok' | { failed: string }> {
    try {
      await pub.simulateContract({ ...callOf(call), ...(blockNumber !== undefined ? { blockNumber } : {}) } as never);
      return 'ok';
    } catch (e) {
      return revertName(e) ?? { failed: causeText(e) };
    }
  }

  return {
    isActive: (a) => read<boolean>('isActive', [a]),
    hasScope: (a, scope) => read<boolean>('hasScope', [a, scope]),
    async treeState(a: Address, scope: Scope): Promise<TreeState> {
      const blockNumber = await pub.getBlockNumber({ cacheTime: 0 });
      const at = <T>(fn: string) => read<T>(fn, [a, scope], blockNumber);
      const [root, count, log, revoked, revLog] = await Promise.all([
        at<Hex>('commitmentRoot'),
        at<bigint>('commitmentCount'),
        at<Hex>('commitmentLog'),
        at<bigint>('revocationCount'),
        at<Hex>('revocationLog'),
      ]);
      return { root: root.toLowerCase() as Hex, count, log, revoked, revLog };
    },
    async rootKnown(a, scope, root) {
      const [known] = await read<readonly [boolean, bigint]>('rootStatus', [a, scope, root]);
      return known;
    },
    async history(a: Address, scope: Scope): Promise<TreeEvent[]> {
      const head = await pub.getBlockNumber({ cacheTime: 0 });
      // An attestor that never posted has no events: the registry's own counters and hash-chain
      // logs, read at the same head, prove it, so the page scan (about 10 s per 1,000 blocks on a
      // Citrate node, identity live 2026-12-13) is skipped.
      const at = <T>(fn: string) => read<T>(fn, [a, scope], head);
      const [count, revoked, log, revLog] = await Promise.all([
        at<bigint>('commitmentCount'),
        at<bigint>('revocationCount'),
        at<Hex>('commitmentLog'),
        at<Hex>('revocationLog'),
      ]);
      if (count === 0n && revoked === 0n && BigInt(log) === 0n && BigInt(revLog) === 0n) {
        cfg.onHistoryProgress?.(head, head);
        return [];
      }
      const out: { e: TreeEvent; block: bigint; index: number }[] = [];
      let currentSpan = span;
      let consecutiveOk = 0;
      for (let from = cfg.fromBlock; from <= head; ) {
        if (cfg.signal?.aborted) throw new AttestorConfigError('registry history read stopped (STARK_ATTESTOR_SYNC_MAX_SEC)');
        const to = from + currentSpan - 1n < head ? from + currentSpan - 1n : head;
        let logs;
        try {
          logs = await pub.getContractEvents({ address, abi: ATTESTOR_REGISTRY_ABI, args: { attestor: a, scope }, fromBlock: from, toBlock: to, strict: true });
        } catch (err) {
          if (cfg.signal?.aborted) throw new AttestorConfigError('registry history read stopped (STARK_ATTESTOR_SYNC_MAX_SEC)');
          if (currentSpan > minSpan && isRetryableLogSpanError(err)) {
            const halved = currentSpan / 2n;
            currentSpan = halved >= minSpan ? halved : minSpan;
            consecutiveOk = 0;
            continue;
          }
          throw err;
        }
        for (const l of logs) {
          const lower = (xs: readonly Hex[]) => xs.map((x) => x.toLowerCase() as Hex);
          const e: TreeEvent =
            l.eventName === 'CommitmentsAdded'
              ? { kind: 'added', firstIndex: l.args.firstIndex, commitments: lower(l.args.commitments), newRoot: l.args.newRoot.toLowerCase() as Hex, log: l.args.log }
              : { kind: 'revoked', commitments: lower(l.args.commitments), newRoot: l.args.newRoot.toLowerCase() as Hex, revLog: l.args.revLog };
          out.push({ e, block: l.blockNumber, index: l.logIndex });
        }
        cfg.onHistoryProgress?.(to, head);
        from = to + 1n;
        consecutiveOk++;
        if (consecutiveOk >= GROW_SPAN_AFTER_OK && currentSpan < span) {
          const doubled = currentSpan * 2n;
          currentSpan = doubled < span ? doubled : span;
          consecutiveOk = 0;
        }
      }
      out.sort((x, y) => (x.block === y.block ? x.index - y.index : x.block < y.block ? -1 : 1));
      return out.map((x) => x.e);
    },
    async submit(call: RegistryCall): Promise<SubmitOutcome> {
      const id = await pub.getChainId();
      if (id !== cfg.chainId) throw new AttestorConfigError(`RPC chain id ${id} is not the configured chain id ${cfg.chainId}`);
      const pre = await simulate(call);
      if (typeof pre === 'object') {
        const code = unknownCode(pre.failed);
        return { kind: 'unknown', cause: `simulation failed: ${pre.failed}`, ...(code ? { code } : {}) };
      }
      if (pre !== 'ok') return { kind: 'reverted', error: pre };

      const inner = encodeFunctionData({ abi: ATTESTOR_REGISTRY_ABI, functionName: call.fn, args: [call.scope, call.commitments, call.newRoot] });
      const callData = encodeFunctionData({ abi: ACCOUNT_EXECUTE_ABI, functionName: 'execute', args: [address, 0n, inner] });
      let opHash: Hex;
      try {
        opHash = await sendAttestorOp({ config: cfg, chain, transport, key }, callData, REGISTRY_NONCE_KEY);
      } catch (e) {
        return { kind: 'unknown', cause: `send failed: ${shortCause(e)}` };
      }

      const deadline = now() + (cfg.receiptTimeoutMs ?? 120_000);
      for (;;) {
        let rc;
        try {
          rc = await transport.receipt(opHash);
        } catch (e) {
          rc = undefined;
          if (now() >= deadline) return { kind: 'unknown', cause: `receipt: ${shortCause(e)}` };
        }
        if (rc) {
          if (rc.success) return { kind: 'mined', txHash: rc.txHash };
          // The account's call reverted inside handleOps: name it against the state it saw.
          try {
            const tx = await pub.getTransactionReceipt({ hash: rc.txHash });
            const why = await simulate(call, tx.blockNumber - 1n);
            return { kind: 'reverted', error: typeof why === 'string' && why !== 'ok' ? why : 'Unknown', txHash: rc.txHash };
          } catch {
            return { kind: 'reverted', error: 'Unknown', txHash: rc.txHash };
          }
        }
        if (now() >= deadline) return { kind: 'unknown', cause: 'receipt timeout' };
        await sleep(cfg.receiptPollMs ?? 2_000);
      }
    },
  };
}

/** The node's refusal of an eth_call from an account with code (revm `RejectCallerWithCode`, G-19). */
export function unknownCode(cause: string): UnknownCode | undefined {
  return /RejectCallerWithCode|senders? with deployed code/i.test(cause) ? 'eth_call_from_contract_refused' : undefined;
}

/**
 * Boot probe: one read-only eth_call FROM the attestor account (a contract) to the registry, the
 * same shape every root-post simulation has. `refused` = the node applies EIP-3607 to eth_call
 * (G-19): no root can be posted until the node is fixed. Never sends anything.
 */
export async function probeCallFromAttestor(
  pub: PublicClient,
  registry: Address,
  attestor: Address,
): Promise<{ ok: true } | { ok: false; code?: UnknownCode; cause: string }> {
  try {
    await pub.readContract({ address: getAddress(registry), abi: ATTESTOR_REGISTRY_ABI, functionName: 'isActive', args: [getAddress(attestor)], account: getAddress(attestor) } as never);
    return { ok: true };
  } catch (e) {
    const cause = causeText(e);
    const code = unknownCode(cause);
    return { ok: false, cause, ...(code ? { code } : {}) };
  }
}

/** The AttestorRegistry custom error name inside a viem error, if any. */
export function revertName(e: unknown): RegistryRevert | undefined {
  if (!(e instanceof BaseError)) return undefined;
  const r = e.walk((x) => x instanceof ContractFunctionRevertedError);
  if (r instanceof ContractFunctionRevertedError) {
    const n = r.data?.errorName;
    if (n && KNOWN_REVERTS.has(n)) return n as RegistryRevert;
    return 'Unknown';
  }
  return undefined;
}

/** shortMessage plus the node's own detail (where revm names `RejectCallerWithCode`). */
function causeText(e: unknown): string {
  const s = shortCause(e);
  return e instanceof BaseError && e.details && !s.includes(e.details) ? `${s} (${e.details.slice(0, 300)})` : s;
}

function shortCause(e: unknown): string {
  if (e instanceof BaseError) return e.shortMessage;
  return e instanceof Error ? e.message : String(e);
}
