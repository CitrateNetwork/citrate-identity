/**
 * Owner decision D1 (2026-12-14): starter SALT for testing the network. One claim per verified
 * person, a fixed amount, sent by the faucet's hybrid PQAccount as a sponsored UserOp. Every
 * identity is SYNTHETIC; keys are generated per run (test keys only).
 */
import { beforeEach, describe, expect, it } from 'vitest';
import { decodeAbiParameters, decodeFunctionData, hexToBytes, keccak256, recoverAddress, toHex, type Hex } from 'viem';

import { SIGNATURE_PARAMS } from '../../src/pq-account/account.js';
import { eip191Digest, verifyMldsa65 } from '../../src/pq-recovery/crypto.js';
import { ACCOUNT_EXECUTE_ABI, CTX_USEROP } from '../../src/sbt/userop.js';
import { MAX_AMOUNT_WEI, MAX_SUBMISSIONS_PER_PERSON, StarterClaimService } from '../../src/faucet/starter-claim.js';
import { ESTIMATE_VERIFICATION_GAS, starterLaneKey } from '../../src/faucet/starter-op.js';
import {
  AMOUNT,
  CHAIN_ID,
  FACTORY_DATA,
  FAUCET,
  MEMBER_A,
  MEMBER_B,
  MEMBER_C,
  NOW,
  SALT,
  fromRpc,
  hashOf,
  member,
  verifiedCase,
  world,
  type World,
} from './doubles.js';

const DAY = 86_400_000;
const sentHash = (w: World, i = 0) => hashOf(w.transport.sent[i] as Record<string, unknown>);
/** The chain executed the person's first operation and the bundler has its receipt. */
const settle = (w: World, personId: string, i = 0) => {
  w.transport.land(sentHash(w, i));
  w.chain.use(FAUCET, starterLaneKey(personId));
};

describe('who may claim: a verified adult person with a bound, deployed member account holding a membership token', () => {
  let w: World;
  beforeEach(async () => {
    w = await world();
    await member(w, 'alice', MEMBER_A);
  });

  const both = async (sub: string) => {
    const s = await w.svc.status(sub);
    const r = await w.svc.request(sub);
    expect(r).toEqual(s);
    return s;
  };

  it('names each missing precondition, sends nothing and records nothing', async () => {
    expect(await both('nobody')).toMatchObject({ state: 'not_verified', reason: 'kyc_not_verified' });
    w.cases.set('alice', verifiedCase('alice', { status: 'pending' }));
    expect(await both('alice')).toMatchObject({ state: 'not_verified', reason: 'kyc_not_verified' });
    w.cases.set('alice', verifiedCase('alice', { expiresAt: NOW }));
    expect(await both('alice')).toMatchObject({ state: 'not_verified', reason: 'kyc_expired' });
    w.cases.set('alice', verifiedCase('alice'));
    w.adult.set('case-alice', 'minor');
    expect(await both('alice')).toMatchObject({ state: 'not_verified', reason: 'not_adult' });
    w.adult.set('case-alice', 'adult');
    w.persons.delete('case-alice');
    expect(await both('alice')).toMatchObject({ state: 'not_verified', reason: 'no_person' });
    w.persons.set('case-alice', { personId: 'p_alice', status: 'revoked' });
    expect(await both('alice')).toMatchObject({ state: 'not_verified', reason: 'person_revoked' });
    w.persons.set('case-alice', { personId: 'p_alice', status: 'live' });

    // Verified, but no member account bound.
    w.cases.set('bob', verifiedCase('bob'));
    w.adult.set('case-bob', 'adult');
    w.persons.set('case-bob', { personId: 'p_bob', status: 'live' });
    expect((await both('bob')).state).toBe('no_account');
    // Bound on another chain only.
    await member(w, 'carol', MEMBER_C, 'p_carol', 1);
    expect((await both('carol')).state).toBe('no_account');

    // Bound, but the account is not on the network yet.
    w.chain.code.delete(MEMBER_A.toLowerCase());
    expect(await both('alice')).toMatchObject({ state: 'account_not_active', account: MEMBER_A });
    // On the network, but it holds no membership token.
    w.chain.member(MEMBER_A);
    w.chain.tokens.set(MEMBER_A.toLowerCase(), 0n);
    expect(await both('alice')).toMatchObject({ state: 'not_member', account: MEMBER_A });

    expect(w.transport.sent).toHaveLength(0);
    expect(w.transport.stubs).toHaveLength(0);
    expect(await w.store.getBySub('alice')).toBeNull();
    expect(w.audit).toHaveLength(0);
  });

  it('a member account that is the faucet itself is never paid', async () => {
    await member(w, 'mallory', FAUCET, 'p_mallory');
    expect(await w.svc.request('mallory')).toMatchObject({ state: 'refused', reason: 'recipient_is_faucet' });
    expect(w.transport.sent).toHaveLength(0);
  });

  it('a failed chain read is an error, never a default answer', async () => {
    w.chain.failReads = true;
    await expect(w.svc.status('alice')).rejects.toThrow('rpc down');
    await expect(w.svc.request('alice')).rejects.toThrow('rpc down');
    expect(await w.store.getBySub('alice')).toBeNull();
  });
});

describe('one claim: a sponsored transfer from the faucet account, settled from its receipt', () => {
  let w: World;
  beforeEach(async () => {
    w = await world();
    await member(w, 'alice', MEMBER_A);
  });

  it('eligible, then pending with the operation hash, then sent once the receipt is in', async () => {
    expect(await w.svc.status('alice')).toEqual({ state: 'eligible', amountWei: AMOUNT.toString() });
    const v = await w.svc.request('alice');
    expect(v).toMatchObject({ state: 'pending', amountWei: AMOUNT.toString(), account: MEMBER_A });
    expect(w.transport.sent).toHaveLength(1);
    expect(v.userOpHash).toBe(sentHash(w));
    expect(await w.svc.status('alice')).toMatchObject({ state: 'pending', userOpHash: v.userOpHash });

    const tx = w.transport.land(v.userOpHash as Hex);
    w.chain.use(FAUCET, starterLaneKey('p_alice'));
    w.clock.t += 30_000;
    expect(await w.svc.processDue()).toBe(1);
    expect(await w.svc.status('alice')).toEqual({ state: 'sent', amountWei: AMOUNT.toString(), account: MEMBER_A, userOpHash: v.userOpHash, txHash: tx });
  });

  it('the operation is execute(member, amount, "") from the faucet on sequence 0 of the person lane, signed by both keys', async () => {
    await w.svc.request('alice');
    const op = fromRpc(w.transport.sent[0] as Record<string, unknown>);
    expect(op.sender).toBe(FAUCET);
    expect(op.nonce).toBe(starterLaneKey('p_alice') << 64n);
    const call = decodeFunctionData({ abi: ACCOUNT_EXECUTE_ABI, data: op.callData });
    expect(call.functionName).toBe('execute');
    expect(call.args).toEqual([MEMBER_A, AMOUNT, '0x']);
    expect(op.factory).toBeUndefined();

    const h = hashOf(w.transport.sent[0] as Record<string, unknown>);
    const [pq, ec] = decodeAbiParameters(SIGNATURE_PARAMS, op.signature);
    expect(pq).toHaveLength(1);
    expect(pq[0]?.index).toBe(0);
    expect(pq[0]?.pk).toBe(toHex(w.key.mldsaPublicKey));
    expect(verifyMldsa65(w.key.mldsaPublicKey, hexToBytes(h), hexToBytes(pq[0]?.sig as Hex), CTX_USEROP)).toBe(true);
    expect(await recoverAddress({ hash: toHex(eip191Digest(hexToBytes(h))), signature: ec[0] as Hex })).toBe(w.key.cosigner);
  });

  it('the sponsor gets the account creation proof; the estimate carries real limits and a non-zero filler', async () => {
    await w.svc.request('alice');
    expect(w.transport.stubs[0]?.ctx).toEqual({ pqAccount: { factoryData: FACTORY_DATA } });
    expect(w.transport.signs[0]?.ctx).toEqual({ pqAccount: { factoryData: FACTORY_DATA } });
    const est = fromRpc(w.transport.estimates[0] as Record<string, unknown>);
    expect(est.verificationGasLimit).toBe(ESTIMATE_VERIFICATION_GAS);
    const [pq, ec] = decodeAbiParameters(SIGNATURE_PARAMS, est.signature);
    expect(hexToBytes(pq[0]?.sig as Hex).every((b) => b !== 0)).toBe(true);
    expect(hexToBytes(ec[0] as Hex).every((b) => b !== 0)).toBe(true);
    // Margins over the estimate: +30 % verification, +20 % call, +10 % pre-verification after
    // 12 gas for each of the 4 zero bytes of the sponsor's stub.
    const op = fromRpc(w.transport.sent[0] as Record<string, unknown>);
    expect(op.verificationGasLimit).toBe(1_300_000n);
    expect(op.callGasLimit).toBe(120_000n);
    expect(op.preVerificationGas).toBe(((200_000n + 48n) * 110n) / 100n);
    // The sponsor signed exactly the limits that were sent.
    expect(fromRpc(w.transport.signs[0]?.op as Record<string, unknown>).preVerificationGas).toBe(op.preVerificationGas);
  });

  it('asking again never pays twice: pending, then sent, and one operation in total', async () => {
    const first = await w.svc.request('alice');
    for (let i = 0; i < 4; i++) expect(await w.svc.request('alice')).toMatchObject({ state: 'pending', userOpHash: first.userOpHash });
    w.transport.land(first.userOpHash as Hex);
    w.chain.use(FAUCET, starterLaneKey('p_alice'));
    w.clock.t += 30_000;
    expect((await w.svc.request('alice')).state).toBe('sent');
    w.clock.t += 400 * DAY;
    expect((await w.svc.request('alice')).state).toBe('sent');
    expect(w.transport.sent).toHaveLength(1);
  });

  it('a paid claim stays paid in the view even after the verification lapses', async () => {
    const v = await w.svc.request('alice');
    w.transport.land(v.userOpHash as Hex);
    w.chain.use(FAUCET, starterLaneKey('p_alice'));
    w.clock.t += 30_000;
    await w.svc.processDue();
    w.cases.set('alice', verifiedCase('alice', { expiresAt: NOW }));
    expect((await w.svc.status('alice')).state).toBe('sent');
    expect((await w.svc.request('alice')).state).toBe('sent');
  });

  it('audit rows carry hashes and public values only', async () => {
    const v = await w.svc.request('alice');
    w.transport.land(v.userOpHash as Hex);
    w.chain.use(FAUCET, starterLaneKey('p_alice'));
    w.clock.t += 30_000;
    await w.svc.processDue();
    expect(w.audit.map((a) => a.action)).toEqual(['faucet.starter.requested', 'faucet.starter.sending', 'faucet.starter.submitted', 'faucet.starter.sent']);
    const text = JSON.stringify(w.audit);
    expect(text).not.toContain('alice');
    expect(text.toLowerCase()).not.toContain(MEMBER_A.toLowerCase());
    expect(w.audit[3]?.detail).toMatchObject({
      personRef: keccak256(toHex('p_alice')),
      accountRef: keccak256(MEMBER_A),
      amountWei: AMOUNT.toString(),
      userOpHash: v.userOpHash,
    });
  });
});

describe('one claim per person, enforced by the record and by the nonce lane', () => {
  let w: World;
  beforeEach(async () => {
    w = await world();
    await member(w, 'alice', MEMBER_A);
  });

  it('a second sign-in or a second account of the same person is refused and nothing is sent for it', async () => {
    await w.svc.request('alice');
    await member(w, 'alice-2', MEMBER_B, 'p_alice');
    expect(await w.svc.request('alice-2')).toEqual({ state: 'refused', amountWei: AMOUNT.toString(), reason: 'person_has_other_account' });
    expect(w.transport.sent).toHaveLength(1);
    expect(await w.store.getBySub('alice-2')).toBeNull();
  });

  it('two people never share one member account', async () => {
    await w.svc.request('alice');
    // A second person whose binding names the same account (the binding store forbids it; the claim table does too).
    w.cases.set('eve', verifiedCase('eve'));
    w.adult.set('case-eve', 'adult');
    w.persons.set('case-eve', { personId: 'p_eve', status: 'live' });
    const svc = new StarterClaimService({
      ...(w.svc as unknown as { deps: ConstructorParameters<typeof StarterClaimService>[0] }).deps,
      accounts: { get: async (sub) => (sub === 'eve' ? await w.accounts.get('alice') : await w.accounts.get(sub)) },
    });
    expect(await svc.request('eve')).toMatchObject({ state: 'refused', reason: 'person_has_other_account' });
    expect(w.transport.sent).toHaveLength(1);
  });

  it('different people get different lanes; the lane key fits 192 bits and is stable', () => {
    const a = starterLaneKey('p_alice');
    expect(a).toBe(starterLaneKey('p_alice'));
    expect(a).not.toBe(starterLaneKey('p_bob'));
    expect(a < 1n << 192n).toBe(true);
  });

  it('a lost operation is resent only while the lane is still at sequence 0, on the same nonce', async () => {
    await w.svc.request('alice');
    w.clock.t += 5 * 60_000;
    await w.svc.processDue();
    expect(w.transport.sent).toHaveLength(1); // inside the resend window: wait
    w.clock.t += 6 * 60_000;
    await w.svc.processDue();
    expect(w.transport.sent).toHaveLength(2);
    expect(w.transport.sent[1]?.nonce).toBe(w.transport.sent[0]?.nonce);
    // Either of the two settles the claim.
    w.transport.land(sentHash(w, 0));
    w.chain.use(FAUCET, starterLaneKey('p_alice'));
    w.clock.t += 30_000;
    await w.svc.processDue();
    expect(await w.svc.status('alice')).toMatchObject({ state: 'sent', userOpHash: sentHash(w, 0) });
  });

  it('once the lane has moved, nothing is ever signed for that person again', async () => {
    await w.svc.request('alice');
    w.chain.use(FAUCET, starterLaneKey('p_alice')); // executed; the bundler has no receipt to show
    w.clock.t += 11 * 60_000;
    await w.svc.processDue();
    expect(w.transport.sent).toHaveLength(1);
    expect((await w.svc.status('alice')).state).toBe('pending');
    w.clock.t += 60 * 60_000;
    await w.svc.processDue();
    expect(await w.svc.status('alice')).toMatchObject({ state: 'refused', reason: 'executed_unconfirmed' });
    w.clock.t += 30 * DAY;
    expect((await w.svc.request('alice')).state).toBe('refused');
    expect(w.transport.sent).toHaveLength(1);
    expect(w.transport.stubs).toHaveLength(1);
  });

  it('an operation that executed and reverted closes the claim for review, is never resent, and frees its budget', async () => {
    const v = await w.svc.request('alice');
    expect(await w.store.reservedTotalWei()).toBe(AMOUNT);
    w.transport.land(v.userOpHash as Hex, false);
    w.chain.use(FAUCET, starterLaneKey('p_alice'));
    w.clock.t += 30_000;
    await w.svc.processDue();
    expect(await w.svc.status('alice')).toMatchObject({ state: 'refused', reason: 'reverted' });
    expect(await w.store.reservedTotalWei()).toBe(0n);
    w.clock.t += DAY;
    await w.svc.request('alice');
    await w.svc.processDue();
    expect(w.transport.sent).toHaveLength(1);
  });

  it('the member standing is checked again before a resend', async () => {
    await w.svc.request('alice');
    w.persons.set('case-alice', { personId: 'p_alice', status: 'revoked' });
    w.clock.t += 11 * 60_000;
    await w.svc.processDue();
    expect(w.transport.sent).toHaveLength(1);
    expect(await w.svc.status('alice')).toMatchObject({ state: 'not_verified', reason: 'person_revoked' });
    // The standing holds again: a new request reopens the same claim (same lane).
    w.persons.set('case-alice', { personId: 'p_alice', status: 'live' });
    expect((await w.svc.status('alice')).state).toBe('eligible');
    expect((await w.svc.request('alice')).state).toBe('pending');
    expect(w.transport.sent).toHaveLength(2);
    expect(w.transport.sent[1]?.nonce).toBe(w.transport.sent[0]?.nonce);
    expect(w.audit.map((a) => a.action)).toContain('faucet.starter.reopened');
  });
});

describe('limits: amount, daily count, lifetime budget, faucet balance, pause', () => {
  it('the daily cap queues the next person and pays them when the window opens', async () => {
    const w = await world({ maxPerDay: 1 });
    await member(w, 'alice', MEMBER_A);
    await member(w, 'bob', MEMBER_B);
    expect((await w.svc.request('alice')).userOpHash).toBeDefined();
    settle(w, 'p_alice');
    expect(await w.svc.request('bob')).toMatchObject({ state: 'pending', reason: 'daily_limit' });
    expect(w.transport.sent).toHaveLength(1);
    w.clock.t += 12 * 3_600_000;
    await w.svc.processDue();
    expect((await w.svc.status('alice')).state).toBe('sent');
    expect(w.transport.sent).toHaveLength(1);
    w.clock.t += 12 * 3_600_000 + 1;
    await w.svc.processDue();
    expect(w.transport.sent).toHaveLength(2);
    expect(fromRpc(w.transport.sent[1] as Record<string, unknown>).nonce).toBe(starterLaneKey('p_bob') << 64n);
  });

  it('two claims stepped at the same moment cannot both pass a daily cap of one', async () => {
    const w = await world({ maxPerDay: 1 });
    await member(w, 'alice', MEMBER_A);
    await member(w, 'bob', MEMBER_B);
    const [a, b] = await Promise.all([w.svc.request('alice'), w.svc.request('bob')]);
    expect(w.transport.sent).toHaveLength(1);
    expect([a.reason, b.reason].filter((r) => r === 'daily_limit')).toHaveLength(1);
  });

  it('the lifetime budget is never exceeded: the next person sees an empty faucet and no claim is recorded', async () => {
    const w = await world({ totalBudgetWei: AMOUNT });
    await member(w, 'alice', MEMBER_A);
    await member(w, 'bob', MEMBER_B);
    await w.svc.request('alice');
    expect(await w.svc.status('bob')).toEqual({ state: 'empty', amountWei: AMOUNT.toString() });
    expect(await w.svc.request('bob')).toEqual({ state: 'empty', amountWei: AMOUNT.toString() });
    expect(await w.store.getBySub('bob')).toBeNull();
    expect(w.transport.sent).toHaveLength(1);
  });

  it('a faucet account that cannot cover one claim is empty; a recorded claim waits and is paid after a top-up', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A);
    w.chain.balances.set(FAUCET.toLowerCase(), AMOUNT - 1n);
    expect((await w.svc.status('alice')).state).toBe('empty');
    expect((await w.svc.request('alice')).state).toBe('empty');
    // The balance runs out between the request and the send.
    w.chain.balances.set(FAUCET.toLowerCase(), AMOUNT);
    const orig = w.chain.getBalance.bind(w.chain);
    let reads = 0;
    w.chain.getBalance = async (a) => (++reads === 1 ? orig(a) : 0n);
    expect(await w.svc.request('alice')).toMatchObject({ state: 'pending', reason: 'faucet_empty' });
    expect(w.transport.sent).toHaveLength(0);
    w.chain.getBalance = orig;
    w.clock.t += 15 * 60_000;
    await w.svc.processDue();
    expect(w.transport.sent).toHaveLength(1);
    expect((await w.svc.status('alice')).reason).toBeUndefined();
  });

  it('paused: no new claim is recorded and a waiting one is not sent until the pause ends', async () => {
    const w = await world({ maxPerDay: 1 });
    await member(w, 'alice', MEMBER_A);
    await member(w, 'bob', MEMBER_B);
    await member(w, 'carol', MEMBER_C);
    await w.svc.request('alice');
    settle(w, 'p_alice');
    await w.svc.request('bob'); // queued behind the daily cap
    w.pause.on = true;
    expect(await w.svc.status('carol')).toEqual({ state: 'paused', amountWei: AMOUNT.toString() });
    expect(await w.svc.request('carol')).toEqual({ state: 'paused', amountWei: AMOUNT.toString() });
    expect(await w.store.getBySub('carol')).toBeNull();
    w.clock.t += DAY + 1;
    await w.svc.processDue();
    expect(w.transport.sent).toHaveLength(1);
    expect(await w.svc.status('bob')).toMatchObject({ state: 'pending', reason: 'paused' });
    w.pause.on = false;
    w.clock.t += 60_000;
    await w.svc.processDue();
    expect(w.transport.sent).toHaveLength(2);
  });

  it('a claim keeps the amount it was recorded with', async () => {
    const w = await world({ maxPerDay: 1 });
    await member(w, 'alice', MEMBER_A);
    await member(w, 'bob', MEMBER_B);
    await w.svc.request('alice');
    settle(w, 'p_alice');
    await w.svc.request('bob');
    const later = new StarterClaimService({
      ...(w.svc as unknown as { deps: ConstructorParameters<typeof StarterClaimService>[0] }).deps,
      config: { ...w.config, maxPerDay: 1, amountWei: 110n * SALT },
    });
    w.clock.t += DAY + 1;
    await later.processDue();
    const call = decodeFunctionData({ abi: ACCOUNT_EXECUTE_ABI, data: fromRpc(w.transport.sent[1] as Record<string, unknown>).callData });
    expect(call.args).toEqual([MEMBER_B, AMOUNT, '0x']);
  });

  it('refuses a configuration without sane limits', async () => {
    const w = await world();
    const deps = (w.svc as unknown as { deps: ConstructorParameters<typeof StarterClaimService>[0] }).deps;
    const make = (over: Record<string, unknown>) => () => new StarterClaimService({ ...deps, config: { ...w.config, ...over } });
    expect(make({ amountWei: 0n })).toThrow();
    expect(make({ amountWei: MAX_AMOUNT_WEI + 1n })).toThrow();
    expect(make({ maxPerDay: 0 })).toThrow();
    expect(make({ maxPerDay: 1.5 })).toThrow();
    expect(make({ totalBudgetWei: AMOUNT - 1n })).toThrow();
    expect(make({ signerIndex: 16 })).toThrow();
    expect(make({})).not.toThrow();
  });
});

describe('failures: nothing is lost, nothing is paid twice', () => {
  let w: World;
  beforeEach(async () => {
    w = await world();
    await member(w, 'alice', MEMBER_A);
  });

  it('a bundler or sponsor failure leaves the claim pending with a growing wait', async () => {
    w.transport.failSend = new Error('bundler down');
    expect(await w.svc.request('alice')).toMatchObject({ state: 'pending', reason: 'transient: Error' });
    const r1 = await w.store.getBySub('alice');
    expect(r1?.attempts).toBe(1);
    expect(r1?.nextAttemptAt).toBe(NOW + 30_000);
    w.clock.t += 30_000;
    await w.svc.processDue();
    expect((await w.store.getBySub('alice'))?.nextAttemptAt).toBe(w.clock.t + 60_000);
    w.transport.failSend = undefined;
    w.clock.t += 60_000;
    await w.svc.processDue();
    expect(w.transport.sent).toHaveLength(1);
    expect((await w.svc.status('alice')).reason).toBeUndefined();
  });

  it('a bundler that reports another hash is a failure, not a submission', async () => {
    w.transport.wrongHash = true;
    expect(await w.svc.request('alice')).toMatchObject({ state: 'pending', reason: 'transient: Error' });
    expect(await w.store.countSubmissionsFor('p_alice')).toBe(0);
    // The hash was recorded before the send, so a receipt for it would still settle the claim.
    expect(await w.store.submissionsFor('p_alice')).toHaveLength(1);
  });

  it('a sponsor naming another paymaster is refused before anything is signed', async () => {
    w.transport.paymaster = MEMBER_C;
    expect(await w.svc.request('alice')).toMatchObject({ state: 'pending', reason: 'transient: Error' });
    expect(w.transport.sent).toHaveLength(0);
  });

  it('a claim that keeps getting lost is closed for review after a bounded number of sends', async () => {
    await w.svc.request('alice');
    for (let i = 0; i < MAX_SUBMISSIONS_PER_PERSON + 2; i++) {
      w.clock.t += 11 * 60_000;
      await w.svc.processDue();
    }
    expect(w.transport.sent).toHaveLength(MAX_SUBMISSIONS_PER_PERSON);
    expect(await w.svc.status('alice')).toMatchObject({ state: 'refused', reason: 'too_many_attempts' });
    expect(new Set(w.transport.sent.map((o) => o.nonce)).size).toBe(1);
  });

  it('the sender on chain is the configured faucet on the configured chain', async () => {
    await w.svc.request('alice');
    expect(w.transport.sent[0]?.sender).toBe(FAUCET);
    expect(CHAIN_ID).toBe(40204);
  });
});
