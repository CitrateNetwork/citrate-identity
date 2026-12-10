/**
 * TEST ONLY: device keys for new-user PQAccounts (fresh ML-DSA-65 + secp256k1 per call; test
 * keys only) and a helper that signs the identity binding the way a wallet does.
 */
import { generateKeyPairSync, sign as nodeSign, type KeyObject } from 'node:crypto';
import { encodeAbiParameters, getAddress, keccak256, toHex, type Address, type Hex } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';

import { CTX_1271, SIGNATURE_PARAMS, bindingHash, erc1271Digest } from '../../src/pq-account/account.js';
import { MODE_HYBRID, encodeConfigV2, localConfigHash, type PqConfigV2 } from '../../src/pq-recovery/config-v2.js';

export const FACTORY = getAddress('0xFac7000000000000000000000000000000000001');
export const IMPL = getAddress('0x1111111111111111111111111111111111111111');
export const CHAIN_ID = 40204;
export const DAY = 24 * 3600;

export interface Device {
  pk: Uint8Array;
  pkHash: Hex;
  priv: KeyObject;
  ecdsa: ReturnType<typeof privateKeyToAccount>;
}

export function device(): Device {
  const gen = generateKeyPairSync as unknown as (t: string) => { publicKey: KeyObject; privateKey: KeyObject };
  const { publicKey, privateKey } = gen('ml-dsa-65');
  const pub = (publicKey.export({ format: 'jwk' }) as { pub?: string }).pub ?? '';
  const pk = new Uint8Array(Buffer.from(pub, 'base64url'));
  return { pk, pkHash: keccak256(toHex(pk)), priv: privateKey, ecdsa: privateKeyToAccount(generatePrivateKey()) };
}

export function guardianPair(n: number): { hash: Hex; cosigner: Address } {
  return { hash: keccak256(toHex(`guardian-${n}`)), cosigner: getAddress(`0x${'6a'.repeat(19)}${n.toString(16).padStart(2, '0')}`) };
}

export function userConfig(d: Device, guardians = 2, over: Partial<PqConfigV2> = {}): PqConfigV2 {
  const gs = Array.from({ length: guardians }, (_, i) => guardianPair(i + 1)).sort((a, b) => (BigInt(a.hash) < BigInt(b.hash) ? -1 : 1));
  return {
    signers: [d.pkHash],
    signerCosigners: [d.ecdsa.address],
    threshold: 1,
    mode: MODE_HYBRID,
    guardians: gs.map((g) => g.hash),
    guardianCosigners: gs.map((g) => g.cosigner),
    guardianThreshold: guardians === 0 ? 0 : 2,
    // PQAccount rule 9: no guardians -> delay 0; guardians -> 14..90 days.
    recoveryDelay: guardians === 0 ? 0 : 14 * DAY,
    ...over,
  };
}

export async function signBinding(
  d: Device,
  sub: string,
  account: Address,
  cfg: PqConfigV2,
  expiresAt: number,
  opts: { ctx?: string; chainId?: number; ecdsaFrom?: Device } = {},
): Promise<Hex> {
  const h = bindingHash(sub, account, opts.chainId ?? CHAIN_ID, localConfigHash(cfg), BigInt(expiresAt));
  const digest = erc1271Digest(account, opts.chainId ?? CHAIN_ID, h);
  const sig = nodeSign(null, Buffer.from(digest.slice(2), 'hex'), {
    key: d.priv,
    context: Buffer.from(opts.ctx ?? CTX_1271),
  } as never);
  const ecdsa = await (opts.ecdsaFrom ?? d).ecdsa.signMessage({ message: { raw: digest } });
  return encodeAbiParameters(SIGNATURE_PARAMS, [[{ index: 0, pk: toHex(d.pk), sig: toHex(new Uint8Array(sig)) }], [ecdsa]]);
}

export { encodeConfigV2 };
