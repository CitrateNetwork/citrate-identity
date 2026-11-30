/**
 * TOK1B I2-3: what the attestor client needs from AttestorRegistry (citrate-chain#521,
 * contracts/src/identity/AttestorRegistry.sol @8b683c96). The viem adapter is
 * `registry-viem.ts`; tests use an in-memory model of the contract.
 *
 * The registry cannot recompute Poseidon roots. It accepts a root from the attestor ONCE
 * (`RootAlreadyUsed`), freezes a removed attestor (`NotActiveAttestor`), and keeps keccak
 * chains over every added and every revoked commitment (`commitmentLog`, `revocationLog`).
 * The client uses those chains to decide, after an ambiguous send, whether its batch landed.
 */

import { encodeAbiParameters, keccak256, type Address, type Hex } from 'viem';

/** Single-bit credential scopes (AttestorRegistry.SCOPE_*). */
export const SCOPE_KYC_INDIVIDUAL = 1;
export const SCOPE_KYB_ORG = 2;
export const SCOPE_DEVICE = 4;
export type Scope = typeof SCOPE_KYC_INDIVIDUAL | typeof SCOPE_KYB_ORG | typeof SCOPE_DEVICE;

export const ZERO_LOG: Hex = `0x${'00'.repeat(32)}`;

/** On-chain state of one attestor tree. */
export interface TreeState {
  root: bigint;
  count: bigint;
  log: Hex;
  revoked: bigint;
  revLog: Hex;
}

/** One logged tree change, in chain order (CommitmentsAdded / CommitmentsRevoked). */
export type TreeEvent =
  | { kind: 'added'; firstIndex: bigint; commitments: bigint[]; newRoot: bigint; log: Hex }
  | { kind: 'revoked'; commitments: bigint[]; newRoot: bigint; revLog: Hex };

export interface RegistryCall {
  fn: 'commit' | 'revoke';
  scope: Scope;
  commitments: bigint[];
  newRoot: bigint;
}

/** Custom errors of AttestorRegistry that an attestor call can hit. */
export type RegistryRevert =
  | 'NotActiveAttestor'
  | 'OutOfScope'
  | 'InvalidScope'
  | 'InvalidFieldElement'
  | 'EmptyBatch'
  | 'AlreadyCommitted'
  | 'UnknownCommitment'
  | 'AlreadyRevoked'
  | 'RootAlreadyUsed'
  | 'Unknown';

export type SubmitOutcome =
  | { kind: 'mined'; txHash: Hex }
  | { kind: 'reverted'; error: RegistryRevert; txHash?: Hex }
  /** Timeout, dropped connection, replaced or unknown transaction: it may or may not land. */
  | { kind: 'unknown'; txHash?: Hex; cause: string };

export interface AttestorRegistryPort {
  isActive(attestor: Address): Promise<boolean>;
  hasScope(attestor: Address, scope: Scope): Promise<boolean>;
  treeState(attestor: Address, scope: Scope): Promise<TreeState>;
  rootKnown(attestor: Address, scope: Scope, root: bigint): Promise<boolean>;
  /** Every tree change by `attestor` in `scope`, oldest first. */
  history(attestor: Address, scope: Scope): Promise<TreeEvent[]>;
  /** Sends one commit or revoke from the attestor's signer and waits for its receipt. */
  submit(call: RegistryCall): Promise<SubmitOutcome>;
}

/** keccak256(abi.encode(h, c)), the contract's log step. */
export function logStep(h: Hex, c: bigint): Hex {
  return keccak256(encodeAbiParameters([{ type: 'bytes32' }, { type: 'uint256' }], [h, c]));
}

export function logChain(h: Hex, cs: readonly bigint[]): Hex {
  let x = h;
  for (const c of cs) x = logStep(x, c);
  return x;
}

export function sameTree(a: TreeState, b: TreeState): boolean {
  return a.root === b.root && a.count === b.count && a.log === b.log && a.revoked === b.revoked && a.revLog === b.revLog;
}
