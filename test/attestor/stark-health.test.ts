/**
 * Health and alerting of the STARK attestor (REVIEWER-C2 note 3 on identity#92; G-19): every
 * operator-relevant state is visible on /health and alerted once per change, including a halt
 * (sticky until restart) and the node refusing eth_call from the attestor account.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';

import { AttestorHalted, type FlushReport } from '../../src/attestor/attestor-client.js';
import { SCOPE_KYC_INDIVIDUAL as KYC } from '../../src/attestor/registry-port.js';
import { DEGRADED_ALERT_AFTER, StarkAttestorMonitor, defaultAttestorAlert, type AttestorAlert } from '../../src/attestor/stark-health.js';
import { runStarkTick } from '../../src/attestor/stark-routes.js';
import { A } from '../helpers/stark-vectors.js';

function monitor() {
  const alerts: AttestorAlert[] = [];
  let t = 1_700_000_000_000;
  const m = new StarkAttestorMonitor(async (a) => void alerts.push(a), () => (t += 1000));
  return { m, alerts };
}

const report = (over: Partial<FlushReport> = {}): FlushReport => ({ scope: KYC, landed: [], dropped: [], gaveUp: false, paused: false, ...over });
const outbox = (adds = 0, revokes = 0) => ({ pending: async () => ({ adds: new Array(adds).fill(A), revokes: new Array(revokes).fill(A) }) });

afterEach(() => vi.restoreAllMocks());

describe('StarkAttestorMonitor', () => {
  it('is absent from /health until configured, then reports its state', async () => {
    const { m, alerts } = monitor();
    expect(m.health()).toBeUndefined();
    await m.disabled('boot_refused', true);
    expect(m.health()).toMatchObject({ state: 'disabled', reason: 'boot_refused' });
    expect(alerts.map((a) => a.state)).toEqual(['disabled']);
  });

  it('alerts a halt once (sticky), and the recovery to ok once', async () => {
    const { m, alerts } = monitor();
    await m.ok();
    await m.halted('diverged');
    await m.halted('diverged');
    expect(m.snapshot()).toMatchObject({ state: 'halted', reason: 'diverged' });
    expect(alerts).toEqual([expect.objectContaining({ event: 'stark_attestor', state: 'halted', previous: 'ok', reason: 'diverged' })]);
    await m.ok();
    expect(alerts.map((a) => a.state)).toEqual(['halted', 'ok']);
  });

  it('a transient failure alerts only after it repeats, and a halt or block is never downgraded by it', async () => {
    const { m, alerts } = monitor();
    await m.ok();
    for (let i = 1; i < DEGRADED_ALERT_AFTER; i++) await m.degraded('root_post_failed: bundler down');
    expect(alerts).toHaveLength(0);
    expect(m.snapshot().state).toBe('degraded');
    await m.degraded('root_post_failed: bundler down');
    expect(alerts.map((a) => a.state)).toEqual(['degraded']);
    await m.degraded('root_post_failed: bundler down');
    expect(alerts).toHaveLength(1);
    await m.blocked('eth_call_from_contract_refused');
    await m.degraded('worker_error: Error');
    expect(m.snapshot()).toMatchObject({ state: 'blocked', reason: 'eth_call_from_contract_refused' });
  });

  it('the default sink writes one operator log line with no commitment and never throws without mail', async () => {
    const err = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    await defaultAttestorAlert({ event: 'stark_attestor', state: 'halted', previous: 'ok', reason: 'frozen', at: 'now' }, {});
    expect(err).toHaveBeenCalledTimes(1);
    const line = String(err.mock.calls[0]![0]);
    expect(line.startsWith('[citrate-identity][attestor-alert] ')).toBe(true);
    expect(JSON.parse(line.slice(line.indexOf('{')))).toMatchObject({ state: 'halted', reason: 'frozen' });
  });
});

describe('runStarkTick: the worker pass records its outcome', () => {
  it('a landed post is ok with counts and lastPostAt', async () => {
    const { m } = monitor();
    await runStarkTick({ tick: async () => report({ landed: [{ fn: 'commit', size: 2, newRoot: A, attempts: 1 }] }) }, outbox(1, 0), m);
    expect(m.snapshot()).toMatchObject({ state: 'ok', pendingAdds: 1, pendingRevokes: 0 });
    expect(m.snapshot().lastPostAt).toBeDefined();
  });

  it('the node refusing eth_call from the attestor (G-19) is blocked, alerted once, never retried as transient', async () => {
    const { m, alerts } = monitor();
    const g19 = report({ gaveUp: true, lastUnknown: { cause: 'simulation failed: execution reverted (revm execution failed: Transaction(RejectCallerWithCode))', code: 'eth_call_from_contract_refused' } });
    await runStarkTick({ tick: async () => g19 }, outbox(3, 0), m);
    await runStarkTick({ tick: async () => g19 }, outbox(4, 0), m);
    expect(m.snapshot()).toMatchObject({ state: 'blocked', reason: 'eth_call_from_contract_refused', pendingAdds: 4 });
    expect(alerts.map((a) => [a.state, a.reason])).toEqual([['blocked', 'eth_call_from_contract_refused']]);
  });

  it('an ordinary give-up or a paused registry is degraded; a halt is halted; nothing throws', async () => {
    const { m } = monitor();
    await runStarkTick({ tick: async () => report({ gaveUp: true, lastUnknown: { cause: 'send failed: sponsor 502' } }) }, outbox(), m);
    expect(m.snapshot()).toMatchObject({ state: 'degraded', reason: 'root_post_failed: send failed: sponsor 502' });
    await runStarkTick({ tick: async () => report({ paused: true }) }, outbox(), m);
    expect(m.snapshot().reason).toBe('registry_paused');
    await runStarkTick({ tick: async () => { throw new AttestorHalted('frozen', 'x'); } }, outbox(), m);
    expect(m.snapshot()).toMatchObject({ state: 'halted', reason: 'frozen' });
    const { m: m2 } = monitor();
    await expect(runStarkTick({ tick: async () => { throw new TypeError('db'); } }, outbox(), m2)).resolves.toBeUndefined();
    expect(m2.snapshot()).toMatchObject({ state: 'degraded', reason: 'worker_error: TypeError' });
  });

  it('a tick with nothing due is ok', async () => {
    const { m } = monitor();
    await runStarkTick({ tick: async () => null }, outbox(), m);
    expect(m.snapshot().state).toBe('ok');
  });
});
