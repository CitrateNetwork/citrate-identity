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
 * HYBRID only, guardianThreshold >= 2 and the 14-day minimum delay.
 */
import { decodeAbiParameters, encodeAbiParameters, isHex, type Address, type Hex } from 'viem';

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
  if (cfg.guardianThreshold < 2 || cfg.guardians.length < cfg.guardianThreshold) return 'new_config_guardian_threshold';
  if (cfg.recoveryDelay < MIN_RECOVERY_DELAY_SEC) return 'new_config_recovery_delay';
  return null;
}
