/**
 * Config V2 (ADR_PQ_ACCOUNTS 13.1): (bytes32[] signers, address[] signerCosigners,
 * uint8 threshold, uint8 mode, bytes32[] guardians, address[] guardianCosigners,
 * uint8 guardianThreshold, uint32 recoveryDelay). The service only co-signs a
 * recovery to a HYBRID config that keeps >= 2 guardians required and the 14-day delay.
 */
import { describe, it, expect } from 'vitest';
import { encodeAbiParameters, type Hex } from 'viem';

import {
  decodeConfigV2,
  encodeConfigV2,
  checkRecoveryConfig,
  CONFIG_V2_PARAM,
  type PqConfigV2,
} from '../../src/pq-recovery/config-v2.js';
import { hybridConfig, h } from './doubles.js';

describe('Config V2 codec', () => {
  it('round-trips through the contract tuple encoding (abi.encode(cfg))', () => {
    const cfg = hybridConfig();
    const enc = encodeConfigV2(cfg);
    expect(enc).toBe(encodeAbiParameters([CONFIG_V2_PARAM], [cfg as never]));
    expect(decodeConfigV2(enc)).toEqual(cfg);
  });

  it('refuses bytes that are not a Config V2 tuple', () => {
    expect(() => decodeConfigV2('0x1234')).toThrow();
    expect(() => decodeConfigV2('not hex' as Hex)).toThrow();
  });
});

describe('checkRecoveryConfig', () => {
  it('accepts a HYBRID config with guardianThreshold >= 2 and the 14-day delay', () => {
    expect(checkRecoveryConfig(hybridConfig())).toBeNull();
  });
  it.each([
    ['new_config_not_hybrid', { mode: 0, signerCosigners: [] }],
    ['new_config_guardian_threshold', { guardianThreshold: 1 }],
    ['new_config_guardian_threshold', { guardians: [h('g1')], guardianCosigners: ['0x00000000000000000000000000000000000000b1'] }],
    ['new_config_recovery_delay', { recoveryDelay: 1_209_599 }],
    ['bad_config', { signerCosigners: ['0x00000000000000000000000000000000000000a1'] }],
    ['bad_config', { guardianCosigners: [] }],
  ] as const)('refuses %s', (code, over) => {
    expect(checkRecoveryConfig(hybridConfig(over as Partial<PqConfigV2>))).toBe(code);
  });
});
