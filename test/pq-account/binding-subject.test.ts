/**
 * The identity binding hash names the subject by its exact text, for every kind of subject.
 *
 * The member app (citrate-core `lanes/l0/pq_account_binding.rs`) and this service must build the
 * same 192 bytes: keccak(tag) | keccak(UTF-8 text of sub) | account | chainId | configHash |
 * expiresAt. `memberAppBindingHash` below lays those bytes out by hand, with no helper from
 * `src/`, so the two sides are compared and not one side with itself. The goldens were computed
 * a third way (a standalone keccak over the same layout) and are shared with citrate-core's
 * `tests/fixtures/aa/pq-account-bind-v1.json`.
 */
import { sign as nodeSign } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { concat, encodeAbiParameters, getAddress, keccak256, pad, stringToBytes, toHex, type Address, type Hex } from 'viem';

import { CTX_1271, SIGNATURE_PARAMS, bindingHash, erc1271Digest, predictPqAccount } from '../../src/pq-account/account.js';
import { InMemoryPqAccountBindingStore, PqAccountRefusal, PqAccountService } from '../../src/pq-account/service.js';
import { encodeConfigV2, localConfigHash, type PqConfigV2 } from '../../src/pq-recovery/config-v2.js';
import { CHAIN_ID, device, FACTORY, IMPL, userConfig, type Device } from './fixtures.js';

const NOW = 1_900_000_000;
/** A subject of a member who signs in with an email or a passkey (an opaque id). */
const OPAQUE_SUB = 'did:citrate:fixture-member';
/** A subject of a member who signs in with a wallet: the checksummed address, 42 characters. */
const WALLET_SUB = '0x52908400098527886E0F7030069857D2E4169EE7';

/** The shared vector's fixed inputs (citrate-core pq-account-bind-v1.json). */
const VECTOR = {
  account: getAddress('0xcf93287820ed36cbf31af7e0f4285ec3b1768bad'),
  chainId: 40204,
  configHash: '0xa0f6978fc654c532aaafd8a33d24b02c40db086815a7cecf2a7605f9d4cfedcd' as Hex,
  expiresAt: 1_796_900_000n,
};

/** The member app's layout, byte for byte, without `bindingHash`. */
function memberAppBindingHash(sub: string, account: Address, chainId: number, configHash: Hex, expiresAt: bigint): Hex {
  return keccak256(
    concat([
      keccak256(stringToBytes('citrate-identity.pq-account-bind.v1')),
      keccak256(stringToBytes(sub)),
      pad(account, { size: 32 }),
      pad(toHex(chainId), { size: 32 }),
      configHash,
      pad(toHex(expiresAt), { size: 32 }),
    ]),
  );
}

/** Signs `hash` the way a device does: ML-DSA-65 under the ERC-1271 context plus the co-signer. */
async function signHash(d: Device, account: Address, hash: Hex): Promise<Hex> {
  const digest = erc1271Digest(account, CHAIN_ID, hash);
  const sig = nodeSign(null, Buffer.from(digest.slice(2), 'hex'), { key: d.priv, context: Buffer.from(CTX_1271) } as never);
  const ecdsa = await d.ecdsa.signMessage({ message: { raw: digest } });
  return encodeAbiParameters(SIGNATURE_PARAMS, [[{ index: 0, pk: toHex(d.pk), sig: toHex(new Uint8Array(sig)) }], [ecdsa]]);
}

function service() {
  const bound: [string, Address][] = [];
  const svc = new PqAccountService({
    factory: FACTORY,
    implementation: IMPL,
    chainId: CHAIN_ID,
    store: new InMemoryPqAccountBindingStore(),
    chain: { getCode: async () => '0x', isValidSignature: async () => false },
    bindWallet: async (sub, a) => {
      bound.push([sub, a]);
    },
    now: () => NOW * 1000,
  });
  return { svc, bound };
}

async function memberAppRequest(sub: string, d: Device = device()) {
  const cfg: PqConfigV2 = userConfig(d, 0);
  const userSalt = toHex(0, { size: 32 });
  const account = predictPqAccount(FACTORY, IMPL, cfg, userSalt);
  const expiresAt = NOW + 300;
  const hash = memberAppBindingHash(sub, account, CHAIN_ID, localConfigHash(cfg), BigInt(expiresAt));
  return { account, body: { config: encodeConfigV2(cfg), userSalt, expiresAt, signature: await signHash(d, account, hash) } };
}

describe('bindingHash: the subject is hashed as its exact text', () => {
  it('reproduces the vector shared with the member app (an opaque subject)', () => {
    expect(bindingHash(OPAQUE_SUB, VECTOR.account, VECTOR.chainId, VECTOR.configHash, VECTOR.expiresAt)).toBe(
      '0x23428d45183c281635480b577e542b9227016a0077cf5e5aa708ff6bb48642d6',
    );
  });

  it('reproduces the wallet-subject vector (a 42-character address subject is text, like any other)', () => {
    expect(bindingHash(WALLET_SUB, VECTOR.account, VECTOR.chainId, VECTOR.configHash, VECTOR.expiresAt)).toBe(
      '0x09095327f7cf3071b7ba974a2abb16e767976819d0fcaad1dba05fa1109502c4',
    );
  });

  it('equals the member app layout for opaque, wallet, short and non-ASCII subjects', () => {
    for (const sub of [OPAQUE_SUB, WALLET_SUB, '6d1b1a4e-6a5f-4f24-9f0b-0e1d2c3b4a59', '0x', '0x1', '0xnot-hex', 'zoë@example.org']) {
      expect(bindingHash(sub, VECTOR.account, VECTOR.chainId, VECTOR.configHash, VECTOR.expiresAt), sub).toBe(
        memberAppBindingHash(sub, VECTOR.account, VECTOR.chainId, VECTOR.configHash, VECTOR.expiresAt),
      );
    }
  });

  it('two subjects that differ only in letter case do not share a hash', () => {
    const h = (sub: string) => bindingHash(sub, VECTOR.account, VECTOR.chainId, VECTOR.configHash, VECTOR.expiresAt);
    expect(h(WALLET_SUB)).not.toBe(h(WALLET_SUB.toLowerCase()));
    expect(h(WALLET_SUB.toLowerCase())).toBe('0x9c19d4e7cd290d927e6945c7896d4037007f32a8fb7442c1ef48f17bfb790e61');
  });
});

describe('PqAccountService.bind accepts what the member app signs', () => {
  it('binds a member who signs in with a wallet', async () => {
    const { svc, bound } = service();
    const r = await memberAppRequest(WALLET_SUB);
    const out = await svc.bind(WALLET_SUB, r.body);
    expect(out.account).toBe(r.account);
    expect(bound).toEqual([[WALLET_SUB, r.account]]);
  });

  it('binds a member with an opaque subject, as before', async () => {
    const { svc, bound } = service();
    const r = await memberAppRequest(OPAQUE_SUB);
    expect((await svc.bind(OPAQUE_SUB, r.body)).account).toBe(r.account);
    expect(bound).toEqual([[OPAQUE_SUB, r.account]]);
  });

  it('still refuses a signature made for another subject, wallet or not', async () => {
    const { svc, bound } = service();
    const r = await memberAppRequest(WALLET_SUB);
    for (const other of [WALLET_SUB.toLowerCase(), '0x8617E340B3D01FA5F11F306F4090FD50E238070D', OPAQUE_SUB]) {
      await expect(svc.bind(other, r.body)).rejects.toMatchObject({ code: 'signature_invalid', status: 401 } satisfies Partial<PqAccountRefusal>);
    }
    expect(bound).toEqual([]);
  });

  it('a binding made before this change is read back unchanged (the stored row carries no subject hash)', async () => {
    const store = new InMemoryPqAccountBindingStore();
    const d = device();
    const cfg = userConfig(d, 0);
    const userSalt = toHex(0, { size: 32 });
    const account = predictPqAccount(FACTORY, IMPL, cfg, userSalt);
    await store.putIfAbsent({ sub: WALLET_SUB, account, configHash: localConfigHash(cfg), chainId: CHAIN_ID, factory: FACTORY, userSalt, config: encodeConfigV2(cfg), createdAt: NOW - 86_400 });
    const svc = new PqAccountService({
      factory: FACTORY,
      implementation: IMPL,
      chainId: CHAIN_ID,
      store,
      chain: { getCode: async () => '0x', isValidSignature: async () => false },
      bindWallet: async () => {},
      now: () => NOW * 1000,
    });
    expect((await svc.get(WALLET_SUB))?.account).toBe(account);
  });
});
