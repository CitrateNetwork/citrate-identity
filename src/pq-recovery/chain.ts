/**
 * Reads from a PQAccount (contracts/src/aa/pq/PQAccount.sol) for the recovery service.
 *
 * DATA SOURCE (Rule 7): every method is an `eth_call` (viem readContract) against the
 * Citrate RPC the server is configured with (PQ_RECOVERY_RPC_URL, else
 * CITRATE_RPC_URL; routes.ts). Nothing is cached: the on-chain guardian threshold,
 * delay, pending recovery, config nonce and digest are read fresh for every request.
 *
 * The RPC is not trusted for what gets signed: the service computes configHash and
 * recoveryDigest itself (config-v2.ts) from the config it checked, the pinned chain
 * id and the on-chain configNonce, and refuses unless the account's own
 * `configHash` / `recoveryDigest` (read here) agree byte for byte.
 */
import type { Address, Hex, PublicClient } from 'viem';

import { CONFIG_V2_PARAM, type PqConfigV2 } from './config-v2.js';

const ERC1271_MAGIC = '0x1626ba7e';

export const PQ_ACCOUNT_ABI = [
  { type: 'function', name: 'guardianThreshold', stateMutability: 'view', inputs: [], outputs: [{ type: 'uint8' }] },
  { type: 'function', name: 'recoveryDelay', stateMutability: 'view', inputs: [], outputs: [{ type: 'uint32' }] },
  { type: 'function', name: 'pendingRecoveryHash', stateMutability: 'view', inputs: [], outputs: [{ type: 'bytes32' }] },
  { type: 'function', name: 'guardians', stateMutability: 'view', inputs: [], outputs: [{ type: 'bytes32[]' }] },
  { type: 'function', name: 'configNonce', stateMutability: 'view', inputs: [], outputs: [{ type: 'uint64' }] },
  {
    type: 'function',
    name: 'configHash',
    stateMutability: 'pure',
    inputs: [{ ...CONFIG_V2_PARAM, name: 'cfg' }],
    outputs: [{ type: 'bytes32' }],
  },
  {
    type: 'function',
    name: 'recoveryDigest',
    stateMutability: 'view',
    inputs: [{ name: 'newConfigHash', type: 'bytes32' }],
    outputs: [{ type: 'bytes32' }],
  },
  {
    type: 'function',
    name: 'isValidSignature',
    stateMutability: 'view',
    inputs: [
      { name: 'hash', type: 'bytes32' },
      { name: 'signature', type: 'bytes' },
    ],
    outputs: [{ type: 'bytes4' }],
  },
] as const;

export interface PqAccountReader {
  guardianThreshold(account: Address): Promise<number>;
  recoveryDelay(account: Address): Promise<number>;
  pendingRecoveryHash(account: Address): Promise<Hex>;
  guardians(account: Address): Promise<Hex[]>;
  configNonce(account: Address): Promise<bigint>;
  configHash(account: Address, cfg: PqConfigV2): Promise<Hex>;
  recoveryDigest(account: Address, newConfigHash: Hex): Promise<Hex>;
  /** ERC-1271: true only for the magic value; a revert or any other value is false. */
  isValidSignature(account: Address, hash: Hex, signature: Hex): Promise<boolean>;
}

export function createViemPqAccountReader(client: PublicClient): PqAccountReader {
  const read = <T>(address: Address, functionName: string, args: readonly unknown[] = []) =>
    client.readContract({ address, abi: PQ_ACCOUNT_ABI, functionName, args } as never) as Promise<T>;
  return {
    guardianThreshold: async (a) => Number(await read<number>(a, 'guardianThreshold')),
    recoveryDelay: async (a) => Number(await read<number>(a, 'recoveryDelay')),
    pendingRecoveryHash: (a) => read<Hex>(a, 'pendingRecoveryHash'),
    guardians: async (a) => [...(await read<readonly Hex[]>(a, 'guardians'))],
    configNonce: async (a) => BigInt(await read<bigint>(a, 'configNonce')),
    configHash: (a, cfg) => read<Hex>(a, 'configHash', [cfg]),
    recoveryDigest: (a, h) => read<Hex>(a, 'recoveryDigest', [h]),
    isValidSignature: async (a, hash, signature) => {
      try {
        const v = await read<Hex>(a, 'isValidSignature', [hash, signature]);
        return v.toLowerCase() === ERC1271_MAGIC;
      } catch {
        return false;
      }
    },
  };
}
