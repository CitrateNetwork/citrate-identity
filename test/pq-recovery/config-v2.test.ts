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
  localConfigHash,
  localRecoveryDigest,
  MODE_HYBRID,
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
    // Contract rules 15/16/17: one classical key per holder and per role.
    ['bad_config', { signerCosigners: ['0x00000000000000000000000000000000000000a1', '0x00000000000000000000000000000000000000a1', '0x00000000000000000000000000000000000000a3'] }],
    ['bad_config', { guardianCosigners: ['0x00000000000000000000000000000000000000b1', '0x00000000000000000000000000000000000000b3', '0x00000000000000000000000000000000000000b3'] }],
    ['bad_config', { guardianCosigners: ['0x00000000000000000000000000000000000000b1', '0x00000000000000000000000000000000000000a2', '0x00000000000000000000000000000000000000b3'] }],
    ['bad_config', { guardianCosigners: ['0x0000000000000000000000000000000000000000', '0x00000000000000000000000000000000000000b2', '0x00000000000000000000000000000000000000b3'] }],
    // Rules 2/7/10: ordered PQ key hashes, no key in both sets.
    ['bad_config', { signers: [h('s1'), h('s2'), h('s3')].sort().reverse() }],
  ] as const)('refuses %s', (code, over) => {
    expect(checkRecoveryConfig(hybridConfig(over as Partial<PqConfigV2>))).toBe(code);
  });
});

describe('local configHash / recoveryDigest (goldens from chain PQAccountGolden.t.sol)', () => {
  const golden: PqConfigV2 = {
    signers: [`0x${'11'.repeat(32)}`, `0x${'22'.repeat(32)}`],
    signerCosigners: ['0x000000000000000000000000000000000000c051', '0x000000000000000000000000000000000000c052'],
    threshold: 2,
    mode: MODE_HYBRID,
    guardians: [`0x${'33'.repeat(32)}`, `0x${'44'.repeat(32)}`],
    guardianCosigners: ['0x0000000000000000000000000000000000006a01', '0x0000000000000000000000000000000000006a02'],
    guardianThreshold: 2,
    recoveryDelay: 1_209_600,
  };

  it('configHash equals GOLDEN_CONFIG_HASH', () => {
    expect(localConfigHash(golden)).toBe('0x99815600fe3815718a957b2c2ca12d8af08ef684cc9322a4c152cb2540975c8b');
  });

  it('recoveryDigest equals GOLDEN_RECOVERY (account 0xAcc0..01, chain 40204, configNonce 0)', () => {
    expect(localRecoveryDigest('0xAcc0000000000000000000000000000000000001', 40204, 0n, localConfigHash(golden))).toBe(
      '0xe27001220f184c8a2ea08d07d7c0680513d4d44cf0056e9dab927c7dbab5beed',
    );
  });

  it('every field, the account, the chain id and the nonce move the digest', () => {
    const base = localRecoveryDigest('0xAcc0000000000000000000000000000000000001', 40204, 0n, localConfigHash(golden));
    const variants: PqConfigV2[] = [
      { ...golden, threshold: 1 },
      { ...golden, guardianThreshold: 1 },
      { ...golden, recoveryDelay: 1_209_601 },
      { ...golden, mode: 0 },
      { ...golden, signerCosigners: [golden.signerCosigners[1]!, golden.signerCosigners[0]!] },
      { ...golden, guardianCosigners: [golden.guardianCosigners[0]!, '0x0000000000000000000000000000000000006a03'] },
    ];
    const seen = new Set([base]);
    for (const v of variants) seen.add(localRecoveryDigest('0xAcc0000000000000000000000000000000000001', 40204, 0n, localConfigHash(v)));
    seen.add(localRecoveryDigest('0xAcc0000000000000000000000000000000000002', 40204, 0n, localConfigHash(golden)));
    seen.add(localRecoveryDigest('0xAcc0000000000000000000000000000000000001', 40205, 0n, localConfigHash(golden)));
    seen.add(localRecoveryDigest('0xAcc0000000000000000000000000000000000001', 40204, 1n, localConfigHash(golden)));
    expect(seen.size).toBe(variants.length + 4);
  });

  it('refuses a nonce outside uint64 and a non-positive chain id', () => {
    const ch = localConfigHash(golden);
    expect(() => localRecoveryDigest('0xAcc0000000000000000000000000000000000001', 40204, 1n << 64n, ch)).toThrow();
    expect(() => localRecoveryDigest('0xAcc0000000000000000000000000000000000001', 0, 0n, ch)).toThrow();
  });
});
