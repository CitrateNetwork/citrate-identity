/**
 * What the attestor client needs from AttestorRegistry (citrate-chain main,
 * contracts/src/identity/AttestorRegistry.sol, AIR_MEMBERSHIP_V2 model). The adapter is
 * `registry-userop.ts` (reads over JSON-RPC, writes as UserOps from the attestor's PQAccount);
 * tests use an in-memory model of the contract.
 *
 * Every commitment and root crosses this ABI as a 48-byte digest (12 x uint32 big-endian, each
 * limb < p; `stark-tree.ts`). The registry cannot recompute Poseidon2 roots. It accepts a root
 * from the attestor ONCE (`RootAlreadyUsed`), freezes a removed attestor, posts the zero digest
 * when every leaf is revoked, and keeps keccak chains over every added and every revoked
 * commitment (`commitmentLog`, `revocationLog`, step keccak256(log || 48 bytes)). The client
 * uses those chains to decide, after an ambiguous send, whether its batch landed.
 */

import { concat, keccak256, type Address, type Hex } from 'viem';

/** Single-bit credential scopes (AttestorRegistry.SCOPE_*). */
export const SCOPE_KYC_INDIVIDUAL = 1;
export const SCOPE_KYB_ORG = 2;
export const SCOPE_DEVICE = 4;
export type Scope = typeof SCOPE_KYC_INDIVIDUAL | typeof SCOPE_KYB_ORG | typeof SCOPE_DEVICE;

export const ZERO_LOG: Hex = `0x${'00'.repeat(32)}`;

/** On-chain state of one attestor tree. `root` is 48-byte lowercase hex. */
export interface TreeState {
  root: Hex;
  count: bigint;
  log: Hex;
  revoked: bigint;
  revLog: Hex;
}

/** One logged tree change, in chain order (CommitmentsAdded / CommitmentsRevoked). */
export type TreeEvent =
  | { kind: 'added'; firstIndex: bigint; commitments: Hex[]; newRoot: Hex; log: Hex }
  | { kind: 'revoked'; commitments: Hex[]; newRoot: Hex; revLog: Hex };

export interface RegistryCall {
  fn: 'commit' | 'revoke';
  scope: Scope;
  commitments: Hex[];
  newRoot: Hex;
}

/** Custom errors of AttestorRegistry that an attestor call can hit. */
export type RegistryRevert =
  | 'NotActiveAttestor'
  | 'AttestorFrozen'
  | 'OutOfScope'
  | 'InvalidScope'
  | 'InvalidFieldElement'
  | 'EmptyBatch'
  | 'AlreadyCommitted'
  | 'UnknownCommitment'
  | 'AlreadyRevoked'
  | 'RootAlreadyUsed'
  | 'NonzeroEmptyRoot'
  | 'NotSealed'
  | 'ContractPaused'
  | 'Unknown';

export type SubmitOutcome =
  | { kind: 'mined'; txHash: Hex }
  | { kind: 'reverted'; error: RegistryRevert; txHash?: Hex }
  /** Timeout, dropped connection, replaced or unknown operation: it may or may not land. */
  | { kind: 'unknown'; txHash?: Hex; cause: string; code?: UnknownCode };

/**
 * A known cause of an `unknown` outcome that retrying will not fix by itself.
 * `eth_call_from_contract_refused`: the node refuses an eth_call whose `from` has code (EIP-3607
 * applied to eth_call, `RejectCallerWithCode`; G-19, fixed in the node). Nothing was sent.
 */
export type UnknownCode = 'eth_call_from_contract_refused';

export interface AttestorRegistryPort {
  isActive(attestor: Address): Promise<boolean>;
  hasScope(attestor: Address, scope: Scope): Promise<boolean>;
  treeState(attestor: Address, scope: Scope): Promise<TreeState>;
  rootKnown(attestor: Address, scope: Scope, root: Hex): Promise<boolean>;
  /** Every tree change by `attestor` in `scope`, oldest first. */
  history(attestor: Address, scope: Scope): Promise<TreeEvent[]>;
  /** Sends one commit or revoke as the attestor and waits for its outcome. */
  submit(call: RegistryCall): Promise<SubmitOutcome>;
}

/** keccak256(abi.encodePacked(h, digest)), the contract's `_logStep` over a 48-byte digest. */
export function logStep(h: Hex, digest: Hex): Hex {
  return keccak256(concat([h, digest]));
}

export function logChain(h: Hex, ds: readonly Hex[]): Hex {
  let x = h;
  for (const d of ds) x = logStep(x, d);
  return x;
}

export function sameTree(a: TreeState, b: TreeState): boolean {
  return (
    a.root.toLowerCase() === b.root.toLowerCase() &&
    a.count === b.count &&
    a.log.toLowerCase() === b.log.toLowerCase() &&
    a.revoked === b.revoked &&
    a.revLog.toLowerCase() === b.revLog.toLowerCase()
  );
}
