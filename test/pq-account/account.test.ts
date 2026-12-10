import { describe, expect, it } from 'vitest';
import { getAddress, keccak256, toBytes, toHex, type Hex } from 'viem';

import {
  checkNewUserConfig,
  createAccountData,
  erc1271Digest,
  predictPqAccount,
  verifyCounterfactual1271,
} from '../../src/pq-account/account.js';
import { MODE_HYBRID, MODE_PQ_ONLY, type PqConfigV2 } from '../../src/pq-recovery/config-v2.js';
import { CHAIN_ID, DAY, device, FACTORY, IMPL, signBinding, userConfig } from './fixtures.js';

/** PQAccountGolden.t.sol `_cfg()`. */
function goldenCfg(): PqConfigV2 {
  const w = (b: string) => `0x${b.repeat(32)}` as Hex;
  return {
    signers: [w('11'), w('22')],
    signerCosigners: [getAddress('0x000000000000000000000000000000000000c051'), getAddress('0x000000000000000000000000000000000000c052')],
    threshold: 2,
    mode: MODE_HYBRID,
    guardians: [w('33'), w('44')],
    guardianCosigners: [getAddress('0x0000000000000000000000000000000000006a01'), getAddress('0x0000000000000000000000000000000000006a02')],
    guardianThreshold: 2,
    recoveryDelay: 14 * DAY,
  };
}

describe('PQAccount goldens (shared with citrate-chain PQAccountGolden.t.sol)', () => {
  it('factory address = GOLDEN_ADDRESS', () => {
    expect(predictPqAccount(FACTORY, IMPL, goldenCfg(), toHex(1, { size: 32 }))).toBe(getAddress('0x5aD411c52aF440461aDC66C13078aFb6801Ba843'));
  });
  it('erc1271Digest = GOLDEN_1271', () => {
    const d = erc1271Digest(getAddress('0xAcc0000000000000000000000000000000000001'), CHAIN_ID, keccak256(toBytes('hello')));
    expect(d).toBe('0xa3665ec1bc9b62c7b0fe5e71dcf84cf95bbf694131ce0a3ba0efc0e5348da15b');
  });
  it('createAccount selector = cast sig 0x4e81f650', () => {
    expect(createAccountData(goldenCfg(), toHex(1, { size: 32 })).slice(0, 10)).toBe('0x4e81f650');
  });
});

describe('new-user config defaults', () => {
  const d = device();
  it('accepts one hybrid signer pair with 2-of-n hybrid guardians and a 14-day delay', () => {
    expect(checkNewUserConfig(userConfig(d))).toBeNull();
    expect(checkNewUserConfig(userConfig(d, 3))).toBeNull();
  });
  it('accepts no guardians with recovery delay 0 (the response warns); refuses a delay without guardians', () => {
    expect(checkNewUserConfig(userConfig(d, 0))).toBeNull();
    expect(checkNewUserConfig(userConfig(d, 0, { recoveryDelay: 14 * DAY }))).toBe('config_recovery_delay');
  });
  it('refuses classical-only or PQ-only modes, more signers, other thresholds', () => {
    expect(checkNewUserConfig(userConfig(d, 2, { mode: MODE_PQ_ONLY }))).toBe('config_not_hybrid');
    expect(checkNewUserConfig(userConfig(d, 2, { threshold: 2 }))).toBe('config_one_signer_pair');
    const two = userConfig(d);
    expect(checkNewUserConfig({ ...two, signers: [...two.signers, `0x${'ff'.repeat(32)}`], signerCosigners: [...two.signerCosigners, getAddress(`0x${'c1'.repeat(20)}`)] })).toBe(
      'config_one_signer_pair',
    );
  });
  it('refuses a single guardian, threshold 1, or guardian keys reused from the signer', () => {
    expect(checkNewUserConfig(userConfig(d, 1))).toBe('config_guardians');
    expect(checkNewUserConfig(userConfig(d, 2, { guardianThreshold: 1 }))).toBe('config_guardians');
    const c = userConfig(d);
    expect(checkNewUserConfig({ ...c, guardianCosigners: [c.signerCosigners[0] as `0x${string}`, c.guardianCosigners[1] as `0x${string}`] })).toBe('config_invalid');
    expect(checkNewUserConfig(userConfig(d, 0, { guardianThreshold: 2 }))).toBe('config_guardians');
  });
  it('refuses a recovery delay outside 14..90 days when there are guardians', () => {
    expect(checkNewUserConfig(userConfig(d, 2, { recoveryDelay: 14 * DAY - 1 }))).toBe('config_recovery_delay');
    expect(checkNewUserConfig(userConfig(d, 0, { recoveryDelay: 91 * DAY }))).toBe('config_recovery_delay');
  });
});

describe('counterfactual ERC-1271 (what PQAccount.isValidSignature would decide)', () => {
  const sub = '6d1b1a4e-6a5f-4f24-9f0b-0e1d2c3b4a59';
  it('accepts the device pair over the binding hash', async () => {
    const d = device();
    const cfg = userConfig(d);
    const account = predictPqAccount(FACTORY, IMPL, cfg, toHex(7, { size: 32 }));
    const sig = await signBinding(d, sub, account, cfg, 1_900_000_000);
    const { bindingHash } = await import('../../src/pq-account/account.js');
    const { localConfigHash } = await import('../../src/pq-recovery/config-v2.js');
    const h = bindingHash(sub, account, CHAIN_ID, localConfigHash(cfg), 1_900_000_000n);
    expect(await verifyCounterfactual1271(account, CHAIN_ID, cfg, h, sig)).toBe(true);
    // Bound to the account, the chain and the hash.
    expect(await verifyCounterfactual1271(predictPqAccount(FACTORY, IMPL, cfg, toHex(8, { size: 32 })), CHAIN_ID, cfg, h, sig)).toBe(false);
    expect(await verifyCounterfactual1271(account, CHAIN_ID + 1, cfg, h, sig)).toBe(false);
    expect(await verifyCounterfactual1271(account, CHAIN_ID, cfg, keccak256(h), sig)).toBe(false);
  });

  it('refuses a wrong ML-DSA context, a missing or foreign classical half, or another key', async () => {
    const d = device();
    const cfg = userConfig(d);
    const account = predictPqAccount(FACTORY, IMPL, cfg, toHex(9, { size: 32 }));
    const { bindingHash } = await import('../../src/pq-account/account.js');
    const { localConfigHash } = await import('../../src/pq-recovery/config-v2.js');
    const h = bindingHash(sub, account, CHAIN_ID, localConfigHash(cfg), 1_900_000_000n);
    const wrongCtx = await signBinding(d, sub, account, cfg, 1_900_000_000, { ctx: 'citrate-pq-account/v1/userop' });
    expect(await verifyCounterfactual1271(account, CHAIN_ID, cfg, h, wrongCtx)).toBe(false);
    const foreignEcdsa = await signBinding(d, sub, account, cfg, 1_900_000_000, { ecdsaFrom: device() });
    expect(await verifyCounterfactual1271(account, CHAIN_ID, cfg, h, foreignEcdsa)).toBe(false);
    const other = device();
    const otherSig = await signBinding(other, sub, account, cfg, 1_900_000_000);
    expect(await verifyCounterfactual1271(account, CHAIN_ID, cfg, h, otherSig)).toBe(false);
    expect(await verifyCounterfactual1271(account, CHAIN_ID, cfg, h, '0x1234')).toBe(false);
  });

  it('refuses the high-s twin of a valid classical signature', async () => {
    const d = device();
    const cfg = userConfig(d);
    const account = predictPqAccount(FACTORY, IMPL, cfg, toHex(10, { size: 32 }));
    const { bindingHash, decodeAccountSignature, SIGNATURE_PARAMS } = await import('../../src/pq-account/account.js');
    const { localConfigHash } = await import('../../src/pq-recovery/config-v2.js');
    const { encodeAbiParameters } = await import('viem');
    const h = bindingHash(sub, account, CHAIN_ID, localConfigHash(cfg), 1_900_000_000n);
    const sig = await signBinding(d, sub, account, cfg, 1_900_000_000);
    const dec = decodeAccountSignature(sig)!;
    const e = dec.ecdsa[0] as string;
    const n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
    const s = BigInt(`0x${e.slice(66, 130)}`);
    const v = parseInt(e.slice(130, 132), 16);
    const twin = `${e.slice(0, 66)}${(n - s).toString(16).padStart(64, '0')}${(v === 27 ? 28 : 27).toString(16)}` as Hex;
    const twinSig = encodeAbiParameters(SIGNATURE_PARAMS, [dec.pq.map((p) => ({ index: p.index, pk: p.pk, sig: p.sig })), [twin]]);
    expect(await verifyCounterfactual1271(account, CHAIN_ID, cfg, h, twinSig)).toBe(false);
  });
});
