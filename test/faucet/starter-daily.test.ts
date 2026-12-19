/**
 * Daily SALT (lane FAUCET-064, opt-in with FAUCET_STARTER_PERIOD=daily): one claim per verified
 * person per rolling 24 hours, each claim on its own nonce lane (one lane per person and round),
 * with the daily cap, the lifetime budget and the pause switch unchanged. The once-per-person
 * mode stays the default and answers exactly as before. Every identity is SYNTHETIC; keys are
 * generated per run (test keys only).
 */
import { describe, expect, it } from 'vitest';
import { type Hex } from 'viem';

import { claimLaneKey, starterLaneKey } from '../../src/faucet/starter-op.js';
import { StarterClaimService } from '../../src/faucet/starter-claim.js';
import { PgStarterClaimStore } from '../../src/faucet/starter-store-pg.js';
import { AMOUNT, FAUCET, MEMBER_A, MEMBER_B, NOW, SALT, fromRpc, hashOf, member, memPool, world, type World } from './doubles.js';

const DAY = 86_400_000;
const iso = (ms: number) => new Date(ms).toISOString();
const sentHash = (w: World, i: number) => hashOf(w.transport.sent[i] as Record<string, unknown>);
const nonceOf = (w: World, i: number) => fromRpc(w.transport.sent[i] as Record<string, unknown>).nonce;
/** The chain executed op `i` on its lane and the bundler has its receipt; the worker settles it. */
async function land(w: World, i: number, lane: bigint, success = true) {
  w.transport.land(sentHash(w, i), success);
  w.chain.use(FAUCET, lane);
  w.clock.t += 30_000;
  await w.svc.processDue();
}

describe('the default stays once per person', () => {
  it('without a period the views carry no period and no next time, and a paid claim is never paid again', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A);
    expect(await w.svc.status('alice')).toEqual({ state: 'eligible', amountWei: AMOUNT.toString() });
    await w.svc.request('alice');
    await land(w, 0, starterLaneKey('p_alice'));
    const v = await w.svc.status('alice');
    expect(v.state).toBe('sent');
    expect(v).not.toHaveProperty('period');
    expect(v).not.toHaveProperty('nextEligibleAt');
    w.clock.t += 3 * DAY;
    expect((await w.svc.request('alice')).state).toBe('sent');
    expect(w.transport.sent).toHaveLength(1);
  });

  it('refuses a period it does not know', async () => {
    const w = await world();
    const deps = (w.svc as unknown as { deps: ConstructorParameters<typeof StarterClaimService>[0] }).deps;
    expect(() => new StarterClaimService({ ...deps, config: { ...w.config, period: 'weekly' as never } })).toThrow('period');
    expect(() => new StarterClaimService({ ...deps, config: { ...w.config, period: 'daily' } })).not.toThrow();
  });
});

describe('daily: one claim per person per rolling 24 hours', () => {
  it('says it is daily, and after a payment names when the next claim opens (24 hours after the send)', async () => {
    const w = await world({ period: 'daily' });
    await member(w, 'alice', MEMBER_A);
    expect(await w.svc.status('alice')).toEqual({ state: 'eligible', amountWei: AMOUNT.toString(), period: 'daily' });
    const sentAt = w.clock.t;
    expect(await w.svc.request('alice')).toMatchObject({ state: 'pending', period: 'daily' });
    await land(w, 0, claimLaneKey('p_alice', 0));
    const v = await w.svc.status('alice');
    expect(v).toMatchObject({ state: 'sent', period: 'daily', nextEligibleAt: iso(sentAt + DAY) });
    // Asking again inside the 24 hours answers with the same paid claim and sends nothing.
    w.clock.t = sentAt + DAY - 1;
    expect(await w.svc.request('alice')).toEqual(v);
    expect(w.transport.sent).toHaveLength(1);
  });

  it('after 24 hours the member may claim again: a new round on a new lane, settled from its own receipt', async () => {
    const w = await world({ period: 'daily' });
    await member(w, 'alice', MEMBER_A);
    await w.svc.request('alice');
    await land(w, 0, claimLaneKey('p_alice', 0));
    w.clock.t = NOW + DAY;
    expect(await w.svc.status('alice')).toEqual({ state: 'eligible', amountWei: AMOUNT.toString(), period: 'daily' });
    const second = await w.svc.request('alice');
    expect(second).toMatchObject({ state: 'pending', period: 'daily' });
    expect(second).not.toHaveProperty('txHash');
    expect(w.transport.sent).toHaveLength(2);
    expect(nonceOf(w, 0)).toBe(starterLaneKey('p_alice') << 64n);
    expect(nonceOf(w, 1)).toBe(claimLaneKey('p_alice', 1) << 64n);
    expect(claimLaneKey('p_alice', 1)).not.toBe(claimLaneKey('p_alice', 0));
    const secondAt = w.clock.t;
    await land(w, 1, claimLaneKey('p_alice', 1));
    expect(await w.svc.status('alice')).toMatchObject({ state: 'sent', userOpHash: sentHash(w, 1), nextEligibleAt: iso(secondAt + DAY) });
    expect(w.audit.map((a) => a.action)).toContain('faucet.starter.next_round');
    expect(w.audit.find((a) => a.action === 'faucet.starter.next_round')?.detail).toMatchObject({ round: 1 });
  });

  it('the 24 hours run from the send, so a claim that waited in the queue is not followed early by the next one', async () => {
    const w = await world({ period: 'daily', maxPerDay: 1 });
    await member(w, 'alice', MEMBER_A);
    await member(w, 'bob', MEMBER_B);
    await w.svc.request('alice');
    await land(w, 0, claimLaneKey('p_alice', 0));
    expect(await w.svc.request('bob')).toMatchObject({ state: 'pending', reason: 'daily_limit', period: 'daily' });
    w.clock.t = NOW + DAY + 1;
    await w.svc.processDue();
    expect(w.transport.sent).toHaveLength(2);
    const bobSentAt = w.clock.t;
    await land(w, 1, claimLaneKey('p_bob', 0));
    expect(await w.svc.status('bob')).toMatchObject({ state: 'sent', nextEligibleAt: iso(bobSentAt + DAY) });
  });

  it('a claim not yet settled blocks the next round, however long it takes', async () => {
    const w = await world({ period: 'daily' });
    await member(w, 'alice', MEMBER_A);
    await w.svc.request('alice');
    w.clock.t += 2 * DAY;
    const v = await w.svc.request('alice');
    expect(v.state).toBe('pending');
    expect(v).not.toHaveProperty('nextEligibleAt');
    expect(new Set(w.transport.sent.map((o) => o.nonce))).toEqual(new Set([w.transport.sent[0]?.nonce]));
  });

  it('two requests at the same moment after 24 hours start one round and send one operation', async () => {
    const w = await world({ period: 'daily' });
    await member(w, 'alice', MEMBER_A);
    await w.svc.request('alice');
    await land(w, 0, claimLaneKey('p_alice', 0));
    w.clock.t = NOW + DAY;
    await Promise.all([w.svc.request('alice'), w.svc.request('alice'), w.svc.request('alice')]);
    expect(w.transport.sent).toHaveLength(2);
    expect(w.audit.filter((a) => a.action === 'faucet.starter.next_round')).toHaveLength(1);
  });
});

describe('daily: the limits still hold', () => {
  it('the lifetime budget counts every earlier round: once it is spent the faucet is empty and no round starts', async () => {
    const w = await world({ period: 'daily', totalBudgetWei: 2n * AMOUNT });
    await member(w, 'alice', MEMBER_A);
    await w.svc.request('alice');
    await land(w, 0, claimLaneKey('p_alice', 0));
    w.clock.t = NOW + DAY;
    await w.svc.request('alice');
    await land(w, 1, claimLaneKey('p_alice', 1));
    expect(await w.store.reservedTotalWei()).toBe(2n * AMOUNT);
    w.clock.t = NOW + 3 * DAY;
    expect(await w.svc.status('alice')).toEqual({ state: 'empty', amountWei: AMOUNT.toString(), period: 'daily' });
    expect(await w.svc.request('alice')).toEqual({ state: 'empty', amountWei: AMOUNT.toString(), period: 'daily' });
    expect(w.transport.sent).toHaveLength(2);
    expect((await w.store.getBySub('alice'))?.round).toBe(1);
  });

  it('a round that reverted paid nothing and frees its budget; the next round opens 24 hours later', async () => {
    const w = await world({ period: 'daily', totalBudgetWei: AMOUNT });
    await member(w, 'alice', MEMBER_A);
    await w.svc.request('alice');
    await land(w, 0, claimLaneKey('p_alice', 0), false);
    expect(await w.svc.status('alice')).toMatchObject({ state: 'refused', reason: 'reverted', period: 'daily' });
    expect(await w.store.reservedTotalWei()).toBe(0n);
    w.clock.t = NOW + DAY;
    expect((await w.svc.request('alice')).state).toBe('pending');
    expect(nonceOf(w, 1)).toBe(claimLaneKey('p_alice', 1) << 64n);
  });

  it('paused: no new round starts, and the paid round stays as it was', async () => {
    const w = await world({ period: 'daily' });
    await member(w, 'alice', MEMBER_A);
    await w.svc.request('alice');
    await land(w, 0, claimLaneKey('p_alice', 0));
    w.clock.t = NOW + DAY;
    w.pause.on = true;
    expect(await w.svc.status('alice')).toEqual({ state: 'paused', amountWei: AMOUNT.toString(), period: 'daily' });
    expect(await w.svc.request('alice')).toEqual({ state: 'paused', amountWei: AMOUNT.toString(), period: 'daily' });
    expect(await w.store.getBySub('alice')).toMatchObject({ round: 0, status: 'sent' });
    expect(w.transport.sent).toHaveLength(1);
  });

  it('a member who lost their standing gets the member-side state, and no round starts', async () => {
    const w = await world({ period: 'daily' });
    await member(w, 'alice', MEMBER_A);
    await w.svc.request('alice');
    await land(w, 0, claimLaneKey('p_alice', 0));
    w.clock.t = NOW + DAY;
    w.persons.set('case-alice', { personId: 'p_alice', status: 'revoked' });
    expect(await w.svc.request('alice')).toMatchObject({ state: 'not_verified', reason: 'person_revoked', period: 'daily' });
    expect(await w.store.getBySub('alice')).toMatchObject({ round: 0, status: 'sent' });
  });

  it('a new round pays the amount configured now; a recorded round keeps its own', async () => {
    const w = await world({ period: 'daily' });
    await member(w, 'alice', MEMBER_A);
    await w.svc.request('alice');
    await land(w, 0, claimLaneKey('p_alice', 0));
    const deps = (w.svc as unknown as { deps: ConstructorParameters<typeof StarterClaimService>[0] }).deps;
    const later = new StarterClaimService({ ...deps, config: { ...w.config, amountWei: 10n * SALT } });
    w.clock.t = NOW + DAY;
    expect(await later.request('alice')).toMatchObject({ state: 'pending', amountWei: (10n * SALT).toString() });
    expect(await w.store.reservedTotalWei()).toBe(AMOUNT + 10n * SALT);
  });
});

describe('switching the period', () => {
  it('once, then daily: a member paid once may claim again 24 hours after that payment, on a new lane', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A);
    await w.svc.request('alice');
    await land(w, 0, starterLaneKey('p_alice'));
    const deps = (w.svc as unknown as { deps: ConstructorParameters<typeof StarterClaimService>[0] }).deps;
    const daily = new StarterClaimService({ ...deps, config: { ...w.config, period: 'daily' } });
    expect((await daily.status('alice')).state).toBe('sent');
    w.clock.t = NOW + DAY;
    expect((await daily.request('alice')).state).toBe('pending');
    expect(nonceOf(w, 1)).toBe(claimLaneKey('p_alice', 1) << 64n);
    expect(await w.store.reservedTotalWei()).toBe(2n * AMOUNT);
  });

  it('daily, then once: a paid round stays paid and nothing more is sent', async () => {
    const w = await world({ period: 'daily' });
    await member(w, 'alice', MEMBER_A);
    await w.svc.request('alice');
    await land(w, 0, claimLaneKey('p_alice', 0));
    w.clock.t = NOW + DAY;
    await w.svc.request('alice');
    await land(w, 1, claimLaneKey('p_alice', 1));
    const deps = (w.svc as unknown as { deps: ConstructorParameters<typeof StarterClaimService>[0] }).deps;
    const once = new StarterClaimService({ ...deps, config: { ...w.config, period: 'once' } });
    w.clock.t += 5 * DAY;
    const v = await once.request('alice');
    expect(v.state).toBe('sent');
    expect(v).not.toHaveProperty('period');
    expect(w.transport.sent).toHaveLength(2);
  });
});

describe('lanes and the table', () => {
  it('round 0 is the first-claim lane; every later round has its own stable 192-bit lane', () => {
    expect(claimLaneKey('p_alice', 0)).toBe(starterLaneKey('p_alice'));
    const keys = [1, 2, 3].map((r) => claimLaneKey('p_alice', r));
    expect(new Set([...keys, starterLaneKey('p_alice'), claimLaneKey('p_bob', 1)]).size).toBe(5);
    expect(claimLaneKey('p_alice', 2)).toBe(keys[1]);
    for (const k of keys) expect(k < 1n << 192n).toBe(true);
    expect(() => claimLaneKey('p_alice', -1)).toThrow();
    expect(() => claimLaneKey('p_alice', 1.5)).toThrow();
  });

  it('a table in its earlier shape gains the round columns; its rows read as round 0', async () => {
    const pool = memPool();
    await pool.query(`CREATE TABLE faucet_starter_claims (
      person_id text PRIMARY KEY, sub text NOT NULL UNIQUE, account text NOT NULL UNIQUE, amount_wei text NOT NULL,
      status text NOT NULL, attempts integer NOT NULL, next_attempt_at bigint NOT NULL, lease_until bigint NOT NULL,
      reserved_at bigint, submitted_at bigint, user_op_hash text, tx_hash text, reason text,
      created_at bigint NOT NULL, updated_at bigint NOT NULL)`);
    await pool.query(`CREATE TABLE faucet_starter_submissions (send_id text PRIMARY KEY, user_op_hash text NOT NULL, person_id text NOT NULL, submitted_at bigint NOT NULL)`);
    await pool.query(
      `INSERT INTO faucet_starter_claims (person_id, sub, account, amount_wei, status, attempts, next_attempt_at, lease_until, reserved_at, created_at, updated_at)
       VALUES ('p1', 's1', $1, $2, 'sent', 1, 0, 0, 5, 5, 5)`,
      [MEMBER_A.toLowerCase(), AMOUNT.toString()],
    );
    await pool.query(`INSERT INTO faucet_starter_submissions (send_id, user_op_hash, person_id, submitted_at) VALUES ('0xaa:5', '0xaa', 'p1', 5)`);
    // Postgres treats CREATE TABLE IF NOT EXISTS on an existing table as a no-op; the in-memory
    // engine does not, so the double skips it here (the tables exist).
    const s = new PgStarterClaimStore({
      ...pool,
      query: (text: string, params?: unknown[]) => (text.startsWith('CREATE TABLE IF NOT EXISTS') ? Promise.resolve({ rows: [] }) : pool.query(text, params)),
    });
    await s.ensureSchema();
    expect(await s.get('p1')).toMatchObject({ round: 0, priorWei: 0n, status: 'sent' });
    expect(await s.submissionsFor('p1')).toEqual(['0xaa' as Hex]);
    expect(await s.submissionsFor('p1', 1)).toEqual([]);
    expect(await s.reservedTotalWei()).toBe(AMOUNT);
  });

  it('starts the next round only from the state it was read in', async () => {
    const s = new PgStarterClaimStore(memPool());
    await s.ensureSchema();
    await s.insertIfAbsent({ personId: 'p1', sub: 's1', account: MEMBER_A, amountWei: AMOUNT }, 10);
    await s.update('p1', { status: 'sent', reservedAt: 10 }, 20);
    const row = await s.get('p1');
    if (!row) throw new Error('no row');
    expect(await s.nextRound(row, { amountWei: AMOUNT, priorWei: AMOUNT }, DAY + 30)).toMatchObject({
      round: 1,
      status: 'pending',
      priorWei: AMOUNT,
      attempts: 0,
      roundAt: DAY + 30,
    });
    // The same read again (a second request that raced): no second round.
    expect(await s.nextRound(row, { amountWei: AMOUNT, priorWei: AMOUNT }, DAY + 31)).toBeNull();
    const now = await s.get('p1');
    expect(now?.reservedAt).toBeUndefined();
    expect(now?.userOpHash).toBeUndefined();
    expect(await s.reservedTotalWei()).toBe(AMOUNT);
  });
});
