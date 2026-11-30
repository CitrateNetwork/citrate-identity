/**
 * TOK1B I2-3: AttestorRegistry over JSON-RPC (viem). ABI from citrate-chain#521 @8b683c96.
 *
 * Configuration is explicit and has NO defaults: `ATTESTOR_RPC_URL`, `ATTESTOR_CHAIN_ID`,
 * `ATTESTOR_REGISTRY_ADDRESS` and `ATTESTOR_REGISTRY_FROM_BLOCK`. The block-0 address of
 * the registry on the TOK1B genesis is not posted yet (crosswalk X2/X3), and this module
 * never guesses one. Before every send the adapter checks the RPC's chain id against the
 * configured one, so a client pointed at the wrong network sends nothing.
 *
 * Transactions are signed through the {@link AttestorSigner} (key by reference). Each call
 * is simulated first, so a deterministic revert comes back by name without a transaction.
 */

import {
  BaseError,
  ContractFunctionRevertedError,
  createPublicClient,
  createWalletClient,
  getAddress,
  http,
  isAddress,
  keccak256,
  parseAbi,
  serializeTransaction,
  type Address,
  type Chain,
  type Hex,
  type PublicClient,
  type Transport,
} from 'viem';
import { toAccount } from 'viem/accounts';
import type { AttestorSigner } from './attestor-signer.js';
import type {
  AttestorRegistryPort,
  RegistryCall,
  RegistryRevert,
  Scope,
  SubmitOutcome,
  TreeEvent,
  TreeState,
} from './registry-port.js';

export const ATTESTOR_REGISTRY_ABI = parseAbi([
  'function commit(uint8 scope, uint256[] commitments, uint256 newRoot)',
  'function revoke(uint8 scope, uint256[] commitments, uint256 newRoot)',
  'function isActive(address attestor) view returns (bool)',
  'function hasScope(address attestor, uint8 scope) view returns (bool)',
  'function commitmentRoot(address attestor, uint8 scope) view returns (uint256)',
  'function commitmentCount(address attestor, uint8 scope) view returns (uint256)',
  'function commitmentLog(address attestor, uint8 scope) view returns (bytes32)',
  'function revocationCount(address attestor, uint8 scope) view returns (uint256)',
  'function revocationLog(address attestor, uint8 scope) view returns (bytes32)',
  'function rootStatus(address attestor, uint8 credScope, uint256 root) view returns (bool known, uint64 supersededAt)',
  'event CommitmentsAdded(address indexed attestor, uint8 indexed scope, uint256 firstIndex, uint256[] commitments, uint256 newRoot, bytes32 log)',
  'event CommitmentsRevoked(address indexed attestor, uint8 indexed scope, uint256[] commitments, uint256 newRoot, bytes32 revLog)',
  'error InvalidScope()',
  'error InvalidFieldElement()',
  'error EmptyBatch()',
  'error NotActiveAttestor(address attestor)',
  'error OutOfScope(address attestor, uint8 scope)',
  'error AlreadyCommitted(uint256 commitment)',
  'error UnknownCommitment(uint256 commitment)',
  'error AlreadyRevoked(uint256 commitment)',
  'error RootAlreadyUsed(uint256 root)',
]);

const KNOWN_REVERTS: ReadonlySet<string> = new Set([
  'NotActiveAttestor',
  'OutOfScope',
  'InvalidScope',
  'InvalidFieldElement',
  'EmptyBatch',
  'AlreadyCommitted',
  'UnknownCommitment',
  'AlreadyRevoked',
  'RootAlreadyUsed',
]);

export class AttestorConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AttestorConfigError';
  }
}

export interface AttestorRegistryConfig {
  rpcUrl: string;
  chainId: number;
  registry: Address;
  fromBlock: bigint;
  /** Block span per eth_getLogs request. */
  logSpan?: bigint;
  receiptTimeoutMs?: number;
}

/** Reads the adapter configuration. Every value is required; nothing is defaulted. */
export function attestorRegistryConfigFromEnv(env: NodeJS.ProcessEnv): AttestorRegistryConfig {
  const rpcUrl = env.ATTESTOR_RPC_URL?.trim();
  if (!rpcUrl || !/^https?:\/\//.test(rpcUrl)) throw new AttestorConfigError('ATTESTOR_RPC_URL is unset or not http(s)');
  const chainId = Number(env.ATTESTOR_CHAIN_ID?.trim());
  if (!Number.isSafeInteger(chainId) || chainId <= 0) throw new AttestorConfigError('ATTESTOR_CHAIN_ID is unset or invalid');
  const registry = env.ATTESTOR_REGISTRY_ADDRESS?.trim();
  if (!registry || !isAddress(registry) || /^0x0{40}$/i.test(registry)) {
    throw new AttestorConfigError('ATTESTOR_REGISTRY_ADDRESS is unset or invalid (no default: the block-0 address is not posted)');
  }
  const fb = env.ATTESTOR_REGISTRY_FROM_BLOCK?.trim();
  if (!fb || !/^\d+$/.test(fb)) throw new AttestorConfigError('ATTESTOR_REGISTRY_FROM_BLOCK is unset or invalid');
  return { rpcUrl, chainId, registry: getAddress(registry), fromBlock: BigInt(fb) };
}

/** Builds the registry port that sends as `signer`. */
export function viemAttestorRegistry(
  cfg: AttestorRegistryConfig,
  signer: AttestorSigner,
  transport: Transport = http(cfg.rpcUrl),
): AttestorRegistryPort {
  const chain = {
    id: cfg.chainId,
    name: `citrate-${cfg.chainId}`,
    nativeCurrency: { name: 'SALT', symbol: 'SALT', decimals: 18 },
    rpcUrls: { default: { http: [cfg.rpcUrl] } },
  } as const satisfies Chain;
  const pub = createPublicClient({ chain, transport }) as PublicClient;
  const account = toAccount({
    address: signer.address,
    async signMessage() {
      throw new Error('the attestor key signs registry transactions only');
    },
    async signTypedData() {
      throw new Error('the attestor key signs registry transactions only');
    },
    async signTransaction(tx) {
      const unsigned = serializeTransaction(tx);
      const sig = await signer.signDigest(keccak256(unsigned));
      return serializeTransaction(tx, { r: sig.r, s: sig.s, yParity: sig.yParity });
    },
  });
  const wallet = createWalletClient({ chain, transport, account });
  const address = cfg.registry;
  const span = cfg.logSpan ?? 10_000n;
  const read = <T>(functionName: string, args: readonly unknown[]) =>
    pub.readContract({ address, abi: ATTESTOR_REGISTRY_ABI, functionName, args } as never) as Promise<T>;

  async function checkChain(): Promise<void> {
    const id = await pub.getChainId();
    if (id !== cfg.chainId) throw new AttestorConfigError(`RPC chain id ${id} is not ATTESTOR_CHAIN_ID ${cfg.chainId}`);
  }

  return {
    isActive: (a) => read<boolean>('isActive', [a]),
    hasScope: (a, scope) => read<boolean>('hasScope', [a, scope]),
    async treeState(a: Address, scope: Scope): Promise<TreeState> {
      const blockNumber = await pub.getBlockNumber({ cacheTime: 0 });
      const at = <T>(fn: string) =>
        pub.readContract({ address, abi: ATTESTOR_REGISTRY_ABI, functionName: fn, args: [a, scope], blockNumber } as never) as Promise<T>;
      const [root, count, log, revoked, revLog] = await Promise.all([
        at<bigint>('commitmentRoot'),
        at<bigint>('commitmentCount'),
        at<Hex>('commitmentLog'),
        at<bigint>('revocationCount'),
        at<Hex>('revocationLog'),
      ]);
      return { root, count, log, revoked, revLog };
    },
    async rootKnown(a, scope, root) {
      const [known] = await read<readonly [boolean, bigint]>('rootStatus', [a, scope, root]);
      return known;
    },
    async history(a: Address, scope: Scope): Promise<TreeEvent[]> {
      const head = await pub.getBlockNumber({ cacheTime: 0 });
      const out: { e: TreeEvent; block: bigint; index: number }[] = [];
      for (let from = cfg.fromBlock; from <= head; from += span) {
        const to = from + span - 1n < head ? from + span - 1n : head;
        const logs = await pub.getContractEvents({
          address,
          abi: ATTESTOR_REGISTRY_ABI,
          args: { attestor: a, scope },
          fromBlock: from,
          toBlock: to,
          strict: true,
        });
        for (const l of logs) {
          const e: TreeEvent =
            l.eventName === 'CommitmentsAdded'
              ? {
                  kind: 'added',
                  firstIndex: l.args.firstIndex,
                  commitments: [...l.args.commitments],
                  newRoot: l.args.newRoot,
                  log: l.args.log,
                }
              : { kind: 'revoked', commitments: [...l.args.commitments], newRoot: l.args.newRoot, revLog: l.args.revLog };
          out.push({ e, block: l.blockNumber, index: l.logIndex });
        }
      }
      out.sort((x, y) => (x.block === y.block ? x.index - y.index : x.block < y.block ? -1 : 1));
      return out.map((x) => x.e);
    },
    async submit(call: RegistryCall): Promise<SubmitOutcome> {
      await checkChain();
      const req = {
        address,
        abi: ATTESTOR_REGISTRY_ABI,
        functionName: call.fn,
        args: [call.scope, call.commitments, call.newRoot],
        account: signer.address,
      } as const;
      try {
        await pub.simulateContract(req);
      } catch (e) {
        const name = revertName(e);
        if (name) return { kind: 'reverted', error: name };
        return { kind: 'unknown', cause: `simulation failed: ${shortCause(e)}` };
      }
      let txHash: Hex;
      try {
        txHash = await wallet.writeContract({ ...req, account, chain });
      } catch (e) {
        const name = revertName(e);
        if (name) return { kind: 'reverted', error: name };
        return { kind: 'unknown', cause: `send failed: ${shortCause(e)}` };
      }
      try {
        const rc = await pub.waitForTransactionReceipt({ hash: txHash, timeout: cfg.receiptTimeoutMs ?? 120_000 });
        if (rc.status === 'success') return { kind: 'mined', txHash };
        // Decode by re-simulating against the state the revert saw.
        try {
          await pub.simulateContract({ ...req, blockNumber: rc.blockNumber - 1n } as never);
        } catch (e) {
          return { kind: 'reverted', error: revertName(e) ?? 'Unknown', txHash };
        }
        return { kind: 'reverted', error: 'Unknown', txHash };
      } catch (e) {
        return { kind: 'unknown', txHash, cause: `receipt: ${shortCause(e)}` };
      }
    },
  };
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

function shortCause(e: unknown): string {
  if (e instanceof BaseError) return e.shortMessage;
  return e instanceof Error ? e.message : String(e);
}
