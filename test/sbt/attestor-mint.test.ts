/**
 * Owner round 7 item 5: the AttestorRegistry fallback mint. A member who passed KYC gets the
 * MemberSBT through mintByAttestor, sent by the attestor's hybrid PQAccount as a sponsored
 * UserOp. Every identity is SYNTHETIC; keys are generated per run (test keys only).
 */
import { beforeEach, describe, expect, it } from 'vitest';
import { newDb } from 'pg-mem';
import { randomBytes } from 'node:crypto';
import {
  decodeAbiParameters,
  decodeFunctionData,
  getAddress,
  hexToBytes,
  keccak256,
  recoverAddress,
  toHex,
  type Address,
  type Hex,
} from 'viem';

import type { KycCase } from '../../src/kyc-cases-pg.js';
import { SIGNATURE_PARAMS } from '../../src/pq-account/account.js';
import { InMemoryPqAccountBindingStore } from '../../src/pq-account/service.js';
import { eip191Digest, verifyMldsa65 } from '../../src/pq-recovery/crypto.js';
import { AttestorMintService, MAX_SUBMISSIONS_PER_PERSON, MintRefused, type AttestorMintConfig } from '../../src/sbt/attestor-mint.js';
import { PgMintStore } from '../../src/sbt/mint-store-pg.js';
import { attestorNullifier, personTagRef, sbtPersonTag } from '../../src/sbt/person-tag.js';
import {
  ACCOUNT_EXECUTE_ABI,
  CTX_USEROP,
  SBT_MINT_ABI,
  mintNonceKey,
  userOpHash,
  type UserOp,
} from '../../src/sbt/userop.js';
import { RpcError } from '../../src/sbt/chain.js';
import { ATTESTOR, CHAIN_ID, ENTRY_POINT, FakeSbtChain, PAYMASTER, RecordingTransport, SBT, attestorKey, bundlerNoReceipt } from './doubles.js';

const NOW = 1_900_000_000_000;
const KEY = randomBytes(32);
const FACTORY_DATA = '0xf00d' as Hex;
const MEMBER_A = getAddress('0xA000000000000000000000000000000000000001');
const MEMBER_B = getAddress('0xB000000000000000000000000000000000000002');
const TAG_A = sbtPersonTag(KEY, 'Zofia Testowa-Kowal', '1991-04-17') as Hex;
const TAG_B = sbtPersonTag(KEY, 'Testo Ejemplo Ruiz', '1985-12-02') as Hex;

function fromRpc(o: Record<string, unknown>): UserOp {
  const b = (k: string) => BigInt(o[k] as string);
  return {
    sender: o.sender as Address,
    nonce: b('nonce'),
    callData: o.callData as Hex,
    callGasLimit: b('callGasLimit'),
    verificationGasLimit: b('verificationGasLimit'),
    preVerificationGas: b('preVerificationGas'),
    maxFeePerGas: b('maxFeePerGas'),
    maxPriorityFeePerGas: b('maxPriorityFeePerGas'),
    ...(o.paymaster
      ? {
          paymaster: o.paymaster as Address,
          paymasterVerificationGasLimit: b('paymasterVerificationGasLimit'),
          paymasterPostOpGasLimit: b('paymasterPostOpGasLimit'),
          paymasterData: o.paymasterData as Hex,
        }
      : {}),
    signature: o.signature as Hex,
  };
}
const hashOf = (o: Record<string, unknown>) => userOpHash(fromRpc(o), ENTRY_POINT, CHAIN_ID);

interface World {
  svc: AttestorMintService;
  chain: FakeSbtChain;
  transport: RecordingTransport;
  store: PgMintStore;
  audit: { actor: string; action: string; detail?: Record<string, unknown> }[];
  cases: Map<string, KycCase>;
  adult: Map<string, 'adult' | 'minor' | 'unknown'>;
  persons: Map<string, { personId: string; status: 'live' | 'revoked' }>;
  tags: Map<string, Hex>;
  accounts: InMemoryPqAccountBindingStore;
  clock: { t: number };
  key: ReturnType<typeof attestorKey>;
}

function verifiedCase(sub: string, over: Partial<KycCase> = {}): KycCase {
  return {
    caseId: `case-${sub}`,
    externalUserId: sub,
    status: 'verified',
    wrappedDek: 'x',
    legalHold: false,
    verifiedAt: NOW - 1000,
    expiresAt: NOW + 365 * 86_400_000,
    createdAt: NOW - 2000,
    updatedAt: NOW - 1000,
    ...over,
  };
}

async function world(over: Partial<AttestorMintConfig> = {}): Promise<World> {
  const key = attestorKey();
  const chain = new FakeSbtChain(key);
  const transport = new RecordingTransport(hashOf);
  const store = new PgMintStore(new (newDb().adapters.createPg().Pool)());
  await store.ensureSchema();
  const audit: World['audit'] = [];
  const cases = new Map<string, KycCase>();
  const adult = new Map<string, 'adult' | 'minor' | 'unknown'>();
  const persons = new Map<string, { personId: string; status: 'live' | 'revoked' }>();
  const tags = new Map<string, Hex>();
  const accounts = new InMemoryPqAccountBindingStore();
  const clock = { t: NOW };
  const svc = new AttestorMintService({
    config: {
      chainId: CHAIN_ID,
      entryPoint: ENTRY_POINT,
      sbt: SBT,
      attestor: ATTESTOR,
      attestorFactoryData: FACTORY_DATA,
      paymaster: PAYMASTER,
      signerIndex: 0,
      maxMintsPerHour: 100,
      ...over,
    },
    cases: {
      getLatestCaseForUser: async (sub) => cases.get(sub),
      getAdultCheck: async (id) => adult.get(id) ?? null,
    },
    dedup: {
      caseBinding: async (id) => persons.get(id) ?? null,
      sbtPersonTag: async (p) => tags.get(p) ?? null,
    },
    accounts,
    store,
    chain,
    transport,
    key,
    audit: { record: async (e) => void audit.push(e) },
    now: () => clock.t,
  });
  return { svc, chain, transport, store, audit, cases, adult, persons, tags, accounts, clock, key };
}

async function member(w: World, sub: string, account: Address, tag: Hex, personId = `p_${sub}`) {
  w.cases.set(sub, verifiedCase(sub));
  w.adult.set(`case-${sub}`, 'adult');
  w.persons.set(`case-${sub}`, { personId, status: 'live' });
  w.tags.set(personId, tag);
  await w.accounts.putIfAbsent({
    sub,
    account,
    configHash: keccak256('0x01'),
    chainId: CHAIN_ID,
    factory: ATTESTOR,
    userSalt: keccak256('0x02'),
    config: '0x',
    createdAt: 1,
  });
}

const refusal = async (p: Promise<unknown>) => {
  try {
    await p;
  } catch (e) {
    if (e instanceof MintRefused) return e.code;
    throw e;
  }
  return 'no refusal';
};

describe('eligibility: only a KYC-verified, adult, deduplicated member with a PQAccount', () => {
  let w: World;
  beforeEach(async () => {
    w = await world();
    await member(w, 'alice', MEMBER_A, TAG_A);
  });

  it('refuses each missing precondition and submits nothing', async () => {
    expect(await refusal(w.svc.request('nobody'))).toBe('kyc_not_verified');
    w.cases.set('alice', verifiedCase('alice', { status: 'pending' }));
    expect(await refusal(w.svc.request('alice'))).toBe('kyc_not_verified');
    w.cases.set('alice', verifiedCase('alice', { expiresAt: NOW }));
    expect(await refusal(w.svc.request('alice'))).toBe('kyc_expired');
    w.cases.set('alice', verifiedCase('alice'));
    w.adult.set('case-alice', 'minor');
    expect(await refusal(w.svc.request('alice'))).toBe('not_adult');
    w.adult.set('case-alice', 'adult');
    w.persons.delete('case-alice');
    expect(await refusal(w.svc.request('alice'))).toBe('no_person');
    w.persons.set('case-alice', { personId: 'p_alice', status: 'revoked' });
    expect(await refusal(w.svc.request('alice'))).toBe('person_revoked');
    w.persons.set('case-alice', { personId: 'p_alice', status: 'live' });
    w.tags.delete('p_alice');
    expect(await refusal(w.svc.request('alice'))).toBe('no_person_tag');
    w.tags.set('p_alice', TAG_A);
    expect(await refusal(w.svc.request('bob'))).toBe('kyc_not_verified');
    w.cases.set('carol', verifiedCase('carol'));
    w.adult.set('case-carol', 'adult');
    w.persons.set('case-carol', { personId: 'p_carol', status: 'live' });
    w.tags.set('p_carol', TAG_B);
    expect(await refusal(w.svc.request('carol'))).toBe('no_pq_account');
    expect(w.transport.sent).toHaveLength(0);
  });

  it('refuses a PQAccount bound on another chain', async () => {
    const x = await world();
    await member(x, 'dan', MEMBER_B, TAG_B);
    const b = await x.accounts.get('dan');
    (b as { chainId: number }).chainId = 1;
    expect(await refusal(x.svc.request('dan'))).toBe('pq_account_other_chain');
  });
});

describe('the sponsored UserOp the attestor account sends', () => {
  it('is execute(sbt, 0, mintByAttestor(member, personTag)) from the attestor, hybrid-signed, paymaster-signed', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A, TAG_A);
    const v = await w.svc.request('alice');
    expect(v.status).toBe('submitted');
    expect(w.transport.sent).toHaveLength(1);
    const op = fromRpc(w.transport.sent[0] as Record<string, unknown>);

    // The sender is the attestor's PQAccount: mintByAttestor authorises msg.sender.
    expect(getAddress(op.sender)).toBe(ATTESTOR);
    const outer = decodeFunctionData({ abi: ACCOUNT_EXECUTE_ABI, data: op.callData });
    expect(outer.args[0]).toBe(SBT);
    expect(outer.args[1]).toBe(0n);
    const inner = decodeFunctionData({ abi: SBT_MINT_ABI, data: outer.args[2] as Hex });
    expect(inner.functionName).toBe('mintByAttestor');
    expect(inner.args).toEqual([MEMBER_A, TAG_A]);

    // The person's own nonce lane: key = top 192 bits of the tag, sequence 0.
    expect(op.nonce >> 64n).toBe(mintNonceKey(TAG_A));
    expect(op.nonce & ((1n << 64n) - 1n)).toBe(0n);

    // Paymaster fields come from pm_getPaymasterData over the estimated gas, never from the stub.
    expect(op.paymaster).toBe(PAYMASTER);
    expect(op.paymasterData).toBe(`0x${'ab'.repeat(40)}`);
    expect(op.callGasLimit).toBe(240_000n);
    // Margins of the shared builder (`sponsored-op.ts`): call +20 %, verification +30 %.
    expect(op.verificationGasLimit).toBe(520_000n);
    const signedOver = fromRpc(w.transport.signs[0]?.op as Record<string, unknown>);
    expect(signedOver.callGasLimit).toBe(op.callGasLimit);
    // The sponsor gets the attestor account's creation calldata as its origin proof.
    expect(w.transport.signs[0]?.ctx).toEqual({ pqAccount: { factoryData: FACTORY_DATA } });
    expect(w.transport.stubs[0]?.ctx).toEqual({ pqAccount: { factoryData: FACTORY_DATA } });

    // Hybrid signature: ML-DSA-65 under CTX_USEROP AND the signer's own EIP-191 co-signature.
    const h = userOpHash(op, ENTRY_POINT, CHAIN_ID);
    expect(v.userOpHash).toBe(h);
    const [pq, ec] = decodeAbiParameters(SIGNATURE_PARAMS, op.signature);
    expect(pq).toHaveLength(1);
    expect(pq[0]?.index).toBe(0);
    expect(keccak256(pq[0]?.pk as Hex)).toBe(w.chain.view.signers[0]);
    expect(verifyMldsa65(hexToBytes(pq[0]?.pk as Hex), hexToBytes(h), hexToBytes(pq[0]?.sig as Hex), CTX_USEROP)).toBe(true);
    expect(verifyMldsa65(hexToBytes(pq[0]?.pk as Hex), hexToBytes(h), hexToBytes(pq[0]?.sig as Hex), 'citrate-pq-account/v1/1271')).toBe(false);
    const who = await recoverAddress({ hash: `0x${Buffer.from(eip191Digest(hexToBytes(h))).toString('hex')}`, signature: ec[0] as Hex });
    expect(getAddress(who)).toBe(w.key.cosigner);
  });

  it('settles from the receipt, then never mints again (idempotent per person)', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A, TAG_A);
    const first = await w.svc.request('alice');
    const tx = keccak256('0x7478');
    w.chain.land(attestorNullifier(TAG_A), MEMBER_A, tx);
    w.transport.receipts.set((first.userOpHash as Hex).toLowerCase(), { success: true, txHash: tx });
    w.clock.t += 60_000;
    const done = await w.svc.request('alice');
    expect(done).toMatchObject({ status: 'minted', tokenId: '1', txHash: tx });
    w.clock.t += 3_600_000;
    expect((await w.svc.request('alice')).status).toBe('minted');
    expect(await w.svc.processDue()).toBe(0);
    expect(w.transport.sent).toHaveLength(1);
  });

  it('a token already on chain for the tag settles without a UserOp, or refuses if someone else holds it', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A, TAG_A);
    w.chain.land(attestorNullifier(TAG_A), MEMBER_A, keccak256('0x01'));
    expect(await w.svc.request('alice')).toMatchObject({ status: 'minted', tokenId: '1' });
    const x = await world();
    await member(x, 'alice', MEMBER_A, TAG_A);
    x.chain.land(attestorNullifier(TAG_A), MEMBER_B, keccak256('0x02'));
    expect(await x.svc.request('alice')).toMatchObject({ status: 'refused', reason: 'person_has_token_elsewhere' });
    const y = await world();
    await member(y, 'alice', MEMBER_A, TAG_A);
    y.chain.land(attestorNullifier(TAG_B), MEMBER_A, keccak256('0x03'));
    expect(await y.svc.request('alice')).toMatchObject({ status: 'refused', reason: 'account_has_token' });
    expect([...w.transport.sent, ...x.transport.sent, ...y.transport.sent]).toHaveLength(0);
  });

  it('one person cannot mint through a second identity account', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A, TAG_A, 'p_same');
    await member(w, 'alice2', MEMBER_B, TAG_A, 'p_same');
    await w.svc.request('alice');
    expect(await refusal(w.svc.request('alice2'))).toBe('person_has_other_account');
    expect(w.transport.sent).toHaveLength(1);
  });

  it('a pending submission is not resent before its window; a reverted one backs off, then is re-evaluated on chain', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A, TAG_A);
    const first = await w.svc.request('alice');
    w.clock.t += 60_000;
    await w.svc.processDue();
    expect(w.transport.sent).toHaveLength(1);
    w.transport.receipts.set((first.userOpHash as Hex).toLowerCase(), { success: false, txHash: keccak256('0x09') });
    w.chain.nonces.set(`${ATTESTOR}:${mintNonceKey(TAG_A)}`, 1n);
    w.clock.t += 60_000;
    await w.svc.processDue();
    expect(await w.svc.status('alice')).toMatchObject({ status: 'pending', reason: 'reverted' });
    expect(w.transport.sent).toHaveLength(1); // no immediate resend after a revert
    const r = await w.store.get('p_alice');
    w.clock.t = (r?.nextAttemptAt as number) + 1;
    await w.svc.processDue();
    expect(w.transport.sent).toHaveLength(2);
    expect(BigInt(w.transport.sent[1]?.nonce as string) & 0xffffn).toBe(1n);
  });

  it('a mint that keeps reverting is refused after the per-person send cap', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A, TAG_A);
    await w.svc.request('alice');
    for (let i = 0; i < 12; i++) {
      const r = await w.store.get('p_alice');
      if (r?.userOpHash) w.transport.receipts.set(r.userOpHash.toLowerCase(), { success: false, txHash: keccak256(toHex(i)) });
      // An executed (reverted) op consumes its nonce, so the next send is a new op.
      w.chain.nonces.set(`${ATTESTOR}:${mintNonceKey(TAG_A)}`, BigInt(i + 1));
      w.clock.t = Math.max(w.clock.t + 60_000, (r?.nextAttemptAt ?? 0) + 1);
      await w.svc.processDue();
    }
    expect(w.transport.sent).toHaveLength(MAX_SUBMISSIONS_PER_PERSON);
    expect(await w.svc.status('alice')).toMatchObject({ status: 'refused', reason: 'too_many_attempts' });
  });

  it('the worker re-checks KYC before every send: a revocation after the request stops the mint', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A, TAG_A);
    w.transport.failSend = new Error('down');
    await w.svc.request('alice');
    w.transport.failSend = undefined;
    w.persons.set('case-alice', { personId: 'p_alice', status: 'revoked' });
    const r = await w.store.get('p_alice');
    w.clock.t = (r?.nextAttemptAt as number) + 1;
    await w.svc.processDue();
    expect(await w.svc.status('alice')).toMatchObject({ status: 'refused', reason: 'person_revoked' });
    expect(w.transport.sent).toHaveLength(0);
    // Eligible again (e.g. a reinstated record): a new request reopens it.
    w.persons.set('case-alice', { personId: 'p_alice', status: 'live' });
    expect((await w.svc.request('alice')).status).toBe('submitted');
  });

  it('refuses a sponsor that names another paymaster or unbounded paymaster gas', async () => {
    const w = await world({ paymaster: getAddress('0x9a70000000000000000000000000000000000002') });
    await member(w, 'alice', MEMBER_A, TAG_A);
    expect((await w.svc.request('alice')).status).toBe('pending');
    expect(w.transport.sent).toHaveLength(0);
  });
});

describe('a receipt read the bundler answers without a receipt', () => {
  const NEW_FEE = async () => ({ maxFeePerGas: 3_000_000_000n, maxPriorityFeePerGas: 1_000_000_000n });

  it('no record is neither a failure nor a success: inside its window the mint waits and no failure is counted', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A, TAG_A);
    await w.svc.request('alice');
    w.transport.receiptError = bundlerNoReceipt('op_unknown');
    for (let i = 0; i < 3; i++) {
      w.clock.t += 60_000;
      await w.svc.processDue();
    }
    const r = await w.store.get('p_alice');
    expect(r).toMatchObject({ status: 'submitted', attempts: 1, nextAttemptAt: w.clock.t + 30_000 });
    expect(r?.reason).toBeUndefined();
    expect(w.transport.receiptReads).toHaveLength(3);
    expect(w.transport.sent).toHaveLength(1);
  });

  it('no record, after the window: the chain decides, and with no token there a new operation is sent', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A, TAG_A);
    await w.svc.request('alice');
    w.transport.receiptError = bundlerNoReceipt('op_unknown');
    w.chain.fees = NEW_FEE;
    w.clock.t += 11 * 60_000;
    await w.svc.processDue();
    expect(w.transport.sent).toHaveLength(2);
    expect(w.transport.sent[1]?.nonce).toBe(w.transport.sent[0]?.nonce);
    expect(await w.svc.status('alice')).toMatchObject({ status: 'submitted', userOpHash: hashOf(w.transport.sent[1] as Record<string, unknown>) });
  });

  it('no record, after the window: a token already on chain settles the mint and nothing more is sent', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A, TAG_A);
    await w.svc.request('alice');
    w.transport.receiptError = bundlerNoReceipt('op_unknown');
    w.chain.land(attestorNullifier(TAG_A), MEMBER_A, keccak256('0x7478'));
    w.clock.t += 11 * 60_000;
    await w.svc.processDue();
    expect(await w.svc.status('alice')).toMatchObject({ status: 'minted', tokenId: '1' });
    expect(w.transport.sent).toHaveLength(1);
  });

  it('a receipt that appears after no-record answers still settles the mint', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A, TAG_A);
    const first = await w.svc.request('alice');
    w.transport.receiptError = bundlerNoReceipt('op_unknown');
    w.clock.t += 60_000;
    await w.svc.processDue();
    w.transport.receiptError = undefined;
    const tx = keccak256('0x7478');
    w.chain.land(attestorNullifier(TAG_A), MEMBER_A, tx);
    w.transport.receipts.set((first.userOpHash as Hex).toLowerCase(), { success: true, txHash: tx });
    w.clock.t += 30_000;
    await w.svc.processDue();
    expect(await w.svc.status('alice')).toMatchObject({ status: 'minted', tokenId: '1', txHash: tx });
    expect((await w.store.get('p_alice'))?.attempts).toBe(1);
  });

  it('dropped: the mint goes back to pending with a wait, then the chain decides and a new operation is sent', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A, TAG_A);
    await w.svc.request('alice');
    w.transport.receiptError = bundlerNoReceipt('op_dropped');
    w.chain.fees = NEW_FEE;
    w.clock.t += 60_000;
    await w.svc.processDue();
    expect(await w.svc.status('alice')).toMatchObject({ status: 'pending', reason: 'op_dropped' });
    expect(w.transport.sent).toHaveLength(1); // no resend in the step that learned of it
    const r = await w.store.get('p_alice');
    expect(r?.attempts).toBe(1);
    expect(r?.nextAttemptAt).toBe(w.clock.t + 60_000);
    w.clock.t = (r?.nextAttemptAt as number) - 1;
    await w.svc.processDue();
    expect(w.transport.sent).toHaveLength(1);
    w.clock.t += 2;
    await w.svc.processDue();
    expect(w.transport.sent).toHaveLength(2);
    expect(w.transport.sent[1]?.nonce).toBe(w.transport.sent[0]?.nonce);
    expect((await w.svc.status('alice'))?.status).toBe('submitted');
  });

  it('dropped again and again ends at the per-person send cap, each time after a longer wait', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A, TAG_A);
    await w.svc.request('alice');
    w.transport.receiptError = bundlerNoReceipt('op_dropped');
    const waits: number[] = [];
    for (let i = 0; i < 2 * MAX_SUBMISSIONS_PER_PERSON + 2; i++) {
      w.chain.fees = async () => ({ maxFeePerGas: BigInt(3_000_000_000 + i), maxPriorityFeePerGas: 1_000_000_000n });
      const before = await w.store.get('p_alice');
      w.clock.t = (before?.nextAttemptAt as number) + 1;
      await w.svc.processDue();
      const after = await w.store.get('p_alice');
      if (after?.reason === 'op_dropped' && before?.status === 'submitted') waits.push((after.nextAttemptAt as number) - w.clock.t);
    }
    expect(w.transport.sent).toHaveLength(MAX_SUBMISSIONS_PER_PERSON);
    expect(await w.svc.status('alice')).toMatchObject({ status: 'refused', reason: 'too_many_attempts' });
    expect(waits).toEqual([60_000, 120_000, 240_000, 480_000, 960_000]);
  });

  it('held by the bundler after a refused send: it waits like an operation with no answer yet, then the chain decides', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A, TAG_A);
    await w.svc.request('alice');
    w.transport.receiptError = bundlerNoReceipt('bundle_refused');
    w.chain.fees = NEW_FEE;
    w.clock.t += 60_000;
    await w.svc.processDue();
    const r = await w.store.get('p_alice');
    expect(r).toMatchObject({ status: 'submitted', attempts: 1, nextAttemptAt: w.clock.t + 30_000 });
    expect(r?.reason).toBeUndefined();
    expect(w.transport.sent).toHaveLength(1);
    w.clock.t += 10 * 60_000;
    await w.svc.processDue();
    expect(w.transport.sent).toHaveLength(2);
    expect(w.transport.sent[1]?.nonce).toBe(w.transport.sent[0]?.nonce);
  });

  it('a word this service does not know is read as no record', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A, TAG_A);
    await w.svc.request('alice');
    w.transport.receiptError = bundlerNoReceipt('op_something_new');
    w.clock.t += 60_000;
    await w.svc.processDue();
    expect(await w.store.get('p_alice')).toMatchObject({ status: 'submitted', attempts: 1 });
    expect(w.transport.sent).toHaveLength(1);
  });

  it('any other bundler error on the read is still a failure of that step: counted, backed off, nothing sent', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A, TAG_A);
    await w.svc.request('alice');
    w.transport.receiptError = new RpcError(-32603, 'eth_getUserOperationReceipt: internal error: op_unknown');
    w.clock.t += 11 * 60_000;
    await w.svc.processDue();
    expect(await w.store.get('p_alice')).toMatchObject({ status: 'submitted', attempts: 2, reason: 'transient: RpcError' });
    expect(w.transport.sent).toHaveLength(1);
  });
});

describe('limits, failures and the chain gate', () => {
  it('the hourly budget counts sends, not persons', async () => {
    const w = await world({ maxMintsPerHour: 2 });
    await member(w, 'alice', MEMBER_A, TAG_A);
    await member(w, 'bob', MEMBER_B, TAG_B);
    const a = await w.svc.request('alice');
    // alice's op is lost: after the resubmit window it is sent again at a new fee (a new op, a
    // second send; an identical rebroadcast would be the same op and count once).
    w.chain.fees = async () => ({ maxFeePerGas: 3_000_000_000n, maxPriorityFeePerGas: 1_000_000_000n });
    w.clock.t += 11 * 60_000;
    await w.svc.processDue();
    expect(w.transport.sent).toHaveLength(2);
    expect(await w.svc.request('bob')).toMatchObject({ status: 'pending', reason: 'rate_limited' });
    void a;
  });

  it('holds mints over the hourly attestor budget, then sends them in the next hour', async () => {
    const w = await world({ maxMintsPerHour: 1 });
    await member(w, 'alice', MEMBER_A, TAG_A);
    await member(w, 'bob', MEMBER_B, TAG_B);
    const a = await w.svc.request('alice');
    expect(a.status).toBe('submitted');
    expect(await w.svc.request('bob')).toMatchObject({ status: 'pending', reason: 'rate_limited' });
    expect(w.transport.sent).toHaveLength(1);
    const tx = keccak256('0x7478');
    w.chain.land(attestorNullifier(TAG_A), MEMBER_A, tx);
    w.transport.receipts.set((a.userOpHash as Hex).toLowerCase(), { success: true, txHash: tx });
    w.clock.t += 3_600_001;
    await w.svc.processDue();
    expect((await w.svc.status('alice'))?.status).toBe('minted');
    expect((await w.svc.status('bob'))?.status).toBe('submitted');
    expect(w.transport.sent).toHaveLength(2);
  });

  it('a bundler failure backs off exponentially and never records a submission', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A, TAG_A);
    w.transport.failSend = new Error('down');
    const a = await w.svc.request('alice');
    expect(a.status).toBe('pending');
    expect(a.userOpHash).toBeUndefined();
    const r1 = await w.store.get('p_alice');
    expect(r1?.attempts).toBe(1);
    w.clock.t = (r1?.nextAttemptAt as number) + 1;
    await w.svc.processDue();
    const r2 = await w.store.get('p_alice');
    expect(r2?.attempts).toBe(2);
    expect((r2?.nextAttemptAt as number) - w.clock.t).toBeGreaterThan((r1?.nextAttemptAt as number) - NOW);
  });

  it('a bundler that reports another UserOp hash is a failure, not a submission', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A, TAG_A);
    w.transport.wrongHash = true;
    expect((await w.svc.request('alice')).status).toBe('pending');
  });

  it('waits while the SBT is not in attestor mode, not sealed, or the attestor lost its scope', async () => {
    for (const [field, value, reason] of [
      ['mode', 1, 'sbt_not_in_attestor_mode'],
      ['sealed', false, 'sbt_not_sealed'],
      ['scope', false, 'attestor_not_active'],
    ] as const) {
      const w = await world();
      await member(w, 'alice', MEMBER_A, TAG_A);
      (w.chain as unknown as Record<string, unknown>)[field] = value;
      expect(await w.svc.request('alice')).toMatchObject({ status: 'pending', reason });
      expect(w.transport.sent).toHaveLength(0);
    }
  });

  it('two concurrent steps for one person send one UserOp (lease)', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A, TAG_A);
    await w.store.insertIfAbsent({ personId: 'p_alice', sub: 'alice', account: MEMBER_A }, NOW);
    await Promise.all([w.svc.process('p_alice'), w.svc.process('p_alice'), w.svc.process('p_alice')]);
    expect(w.transport.sent).toHaveLength(1);
  });
});

describe('audit: hashes only, never identity data', () => {
  it('records each transition with the tag and account as hashes', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A, TAG_A);
    const first = await w.svc.request('alice');
    const tx = keccak256('0x7478');
    w.chain.land(attestorNullifier(TAG_A), MEMBER_A, tx);
    w.transport.receipts.set((first.userOpHash as Hex).toLowerCase(), { success: true, txHash: tx });
    w.clock.t += 60_000;
    await w.svc.request('alice');
    expect(w.audit.map((a) => a.action)).toEqual([
      'sbt.attestor-mint.requested',
      'sbt.attestor-mint.submitted',
      'sbt.attestor-mint.minted',
    ]);
    const text = JSON.stringify(w.audit);
    expect(text).not.toContain(TAG_A.slice(2));
    expect(text.toLowerCase()).not.toContain(MEMBER_A.slice(2).toLowerCase());
    expect(text).not.toContain('alice');
    expect(text).not.toMatch(/zofia|kowal|1991/i);
    for (const a of w.audit) {
      expect(a.detail?.personTagRef).toBe(personTagRef(TAG_A));
      expect(a.detail?.accountRef).toBe(keccak256(MEMBER_A));
    }
  });
});
