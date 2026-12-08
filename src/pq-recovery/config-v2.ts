/**
 * PQAccount Config V2 (ADR_PQ_ACCOUNTS 13.1; contracts/src/aa/pq/PQAccount.sol `Config`):
 *   (bytes32[] signers, address[] signerCosigners, uint8 threshold, uint8 mode,
 *    bytes32[] guardians, address[] guardianCosigners, uint8 guardianThreshold,
 *    uint32 recoveryDelay)
 * The wallet sends the proposed recovery config as `abi.encode(cfg)`.
 *
 * {@link checkRecoveryConfig} is the service's own gate on what it will co-sign
 * (13.2 step 4). The contract enforces more (_validateConfig: ordering, duplicates,
 * bounds); these checks are the policy the service must never sign past:
 * HYBRID only, guardianThreshold >= 2 and the 14-day minimum delay, plus the
 * contract's classical-key distinctness rules (15, 16, 17), so the service never
 * co-signs a config the account would refuse.
 *
 * {@link localConfigHash} and {@link localRecoveryDigest} recompute the account's
 * `configHash(cfg)` and `recoveryDigest(h)` in-process, so the digest the service
 * signs is derived from the config it checked, never taken from the RPC alone
 * (the RPC values are only a cross-check). Pinned to PQAccount.sol by the golden
 * vectors of PQAccountGolden.t.sol (test/pq-recovery/config-v2.test.ts).
 */
import { decodeAbiParameters, encodeAbiParameters, getAddress, isHex, keccak256, toBytes, type Address, type Hex } from 'viem';

import { MIN_RECOVERY_DELAY_SEC } from './crypto.js';

export const MODE_PQ_ONLY = 0;
export const MODE_HYBRID = 1;

export const CONFIG_V2_PARAM = {
  type: 'tuple',
  components: [
    { name: 'signers', type: 'bytes32[]' },
    { name: 'signerCosigners', type: 'address[]' },
    { name: 'threshold', type: 'uint8' },
    { name: 'mode', type: 'uint8' },
    { name: 'guardians', type: 'bytes32[]' },
    { name: 'guardianCosigners', type: 'address[]' },
    { name: 'guardianThreshold', type: 'uint8' },
    { name: 'recoveryDelay', type: 'uint32' },
  ],
} as const;

export interface PqConfigV2 {
  signers: Hex[];
  signerCosigners: Address[];
  threshold: number;
  mode: number;
  guardians: Hex[];
  guardianCosigners: Address[];
  guardianThreshold: number;
  recoveryDelay: number;
}

/** PQAccount.CONFIG_TAG */
export const CONFIG_TAG: Hex = keccak256(toBytes('citrate.pq-account.config.v1'));
/** PQAccount.RECOVERY_TYPEHASH */
export const RECOVERY_TYPEHASH: Hex = keccak256(toBytes('citrate.pq-account.recovery.v1'));

/**
 * `PQAccount.configHash(cfg)`: keccak256(abi.encode(CONFIG_TAG, signers, signerCosigners,
 * threshold, uint8(mode), guardians, guardianCosigners, guardianThreshold, recoveryDelay)).
 */
export function localConfigHash(cfg: PqConfigV2): Hex {
  return keccak256(
    encodeAbiParameters(
      [
        { type: 'bytes32' },
        { type: 'bytes32[]' },
        { type: 'address[]' },
        { type: 'uint8' },
        { type: 'uint8' },
        { type: 'bytes32[]' },
        { type: 'address[]' },
        { type: 'uint8' },
        { type: 'uint32' },
      ],
      [
        CONFIG_TAG,
        cfg.signers,
        cfg.signerCosigners.map((a) => getAddress(a)),
        cfg.threshold,
        cfg.mode,
        cfg.guardians,
        cfg.guardianCosigners.map((a) => getAddress(a)),
        cfg.guardianThreshold,
        cfg.recoveryDelay,
      ],
    ),
  );
}

/**
 * `PQAccount.recoveryDigest(newConfigHash)` for `account` on `chainId` at `configNonce`:
 * keccak256(abi.encode(RECOVERY_TYPEHASH, account, chainId, configNonce, newConfigHash)).
 */
export function localRecoveryDigest(account: Address, chainId: number, configNonce: bigint, newConfigHash: Hex): Hex {
  if (!Number.isSafeInteger(chainId) || chainId <= 0) throw new Error('chainId must be a positive integer');
  if (configNonce < 0n || configNonce >= 1n << 64n) throw new Error('configNonce must be a uint64');
  return keccak256(
    encodeAbiParameters(
      [{ type: 'bytes32' }, { type: 'address' }, { type: 'uint256' }, { type: 'uint256' }, { type: 'bytes32' }],
      [RECOVERY_TYPEHASH, getAddress(account), BigInt(chainId), configNonce, newConfigHash],
    ),
  );
}

export function encodeConfigV2(cfg: PqConfigV2): Hex {
  return encodeAbiParameters([CONFIG_V2_PARAM], [cfg as never]);
}

/** Decodes `abi.encode(cfg)`; throws on anything else. */
export function decodeConfigV2(data: Hex): PqConfigV2 {
  if (!isHex(data, { strict: true })) throw new Error('config is not hex');
  const [c] = decodeAbiParameters([CONFIG_V2_PARAM], data);
  const cfg: PqConfigV2 = {
    signers: c.signers.map((x) => x.toLowerCase() as Hex),
    signerCosigners: c.signerCosigners.map((a) => a.toLowerCase() as Address),
    threshold: Number(c.threshold),
    mode: Number(c.mode),
    guardians: c.guardians.map((x) => x.toLowerCase() as Hex),
    guardianCosigners: c.guardianCosigners.map((a) => a.toLowerCase() as Address),
    guardianThreshold: Number(c.guardianThreshold),
    recoveryDelay: Number(c.recoveryDelay),
  };
  // Strict: the bytes must be exactly the canonical encoding (no trailing data).
  if (encodeConfigV2(cfg).toLowerCase() !== data.toLowerCase()) throw new Error('config is not a canonical Config V2 encoding');
  return cfg;
}

export type RecoveryConfigRefusal =
  | 'new_config_not_hybrid'
  | 'new_config_guardian_threshold'
  | 'new_config_recovery_delay'
  | 'bad_config';

/** Null when the service may co-sign a recovery to `cfg`, else the refusal code. */
export function checkRecoveryConfig(cfg: PqConfigV2): RecoveryConfigRefusal | null {
  if (cfg.mode !== MODE_HYBRID) return 'new_config_not_hybrid';
  if (cfg.signers.length === 0 || cfg.signerCosigners.length !== cfg.signers.length) return 'bad_config';
  if (cfg.threshold < 1 || cfg.threshold > cfg.signers.length) return 'bad_config';
  if (cfg.guardianCosigners.length !== cfg.guardians.length) return 'bad_config';
  // Contract rules 13/12 (zero), 15 (signer co-signers distinct), 16 (guardian co-signers
  // distinct) and 17 (no classical key in both sets): one key per role and per holder.
  const zero = '0x0000000000000000000000000000000000000000';
  const sc = cfg.signerCosigners.map((a) => a.toLowerCase());
  const gc = cfg.guardianCosigners.map((a) => a.toLowerCase());
  if (sc.includes(zero) || gc.includes(zero)) return 'bad_config';
  if (new Set(sc).size !== sc.length || new Set(gc).size !== gc.length) return 'bad_config';
  if (gc.some((g) => sc.includes(g))) return 'bad_config';
  // Rules 2, 7 and 10: PQ key hashes strictly increasing, non-zero, and no key in both sets.
  if (!strictlyIncreasing(cfg.signers) || !strictlyIncreasing(cfg.guardians)) return 'bad_config';
  const signerSet = new Set(cfg.signers.map((x) => x.toLowerCase()));
  if (cfg.guardians.some((g) => signerSet.has(g.toLowerCase()))) return 'bad_config';
  if (cfg.guardianThreshold < 2 || cfg.guardians.length < cfg.guardianThreshold) return 'new_config_guardian_threshold';
  if (cfg.recoveryDelay < MIN_RECOVERY_DELAY_SEC) return 'new_config_recovery_delay';
  return null;
}

function strictlyIncreasing(xs: Hex[]): boolean {
  let prev = 0n;
  for (const x of xs) {
    const v = BigInt(x);
    if (v === 0n || v <= prev) return false;
    prev = v;
  }
  return true;
}
