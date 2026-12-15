/**
 * Hardening of the starter claim after independent review: the settlement record, the per-claim
 * ceiling, the boot checks, the pause switch, the daily gate and the member-side answers. Every
 * identity is SYNTHETIC; keys are generated per run (test keys only).
 */
import { describe, expect, it } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { decodeFunctionData, getAddress, keccak256, toHex, type Address, type Hex } from 'viem';

import { createAccountData } from '../../src/pq-account/account.js';
import { MODE_HYBRID, localConfigHash, type PqConfigV2 } from '../../src/pq-recovery/config-v2.js';
import type { AttestorAccountView } from '../../src/sbt/attestor-key.js';
import { RpcError, jsonRpc } from '../../src/sbt/chain.js';
import { ACCOUNT_EXECUTE_ABI } from '../../src/sbt/userop.js';
import { MAX_AMOUNT_WEI } from '../../src/faucet/starter-claim.js';
import { buildStarterOp, starterCallData, starterLaneKey } from '../../src/faucet/starter-op.js';
import { checkFaucetAccount, checkPauseFolder, parseStarterEnv, pauseSwitch } from '../../src/faucet/starter-routes.js';
import { PgStarterClaimStore } from '../../src/faucet/starter-store-pg.js';
import { attestorKey, bundlerNoReceipt } from '../sbt/doubles.js';
import {
  AMOUNT,
  CHAIN_ID,
  ENTRY_POINT,
  FACTORY_DATA,
  FAUCET,
  FakeStarterChain,
  MEMBER_A,
  MEMBER_B,
  MEMBER_C,
  NOW,
  PAYMASTER,
  RecordingTransport,
  SALT,
  hashOf,
  member,
  memPool,
  world,
  type World,
} from './doubles.js';

const DAY = 86_400_000;
const HOUR = 3_600_000;
const sentHash = (w: World, i = 0) => hashOf(w.transport.sent[i] as Record<string, unknown>);
const actions = (w: World) => w.audit.map((a) => a.action);
/** Makes every waiting or closed row due now, as the passing of time would. */
const dueNow = (w: World) => w.pool.query('UPDATE faucet_starter_claims SET next_attempt_at = 0, lease_until = 0');

describe('the settlement record is written before the send', () => {
  it('the hash and its audit row exist before the bundler sees the operation', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A);
    const seen: { hashes: Hex[]; audit: string[]; hashInAudit: boolean }[] = [];
    const send = w.transport.send.bind(w.transport);
    w.transport.send = async (op) => {
      const h = hashOf(op);
      seen.push({
        hashes: await w.store.submissionsFor('p_alice'),
        audit: actions(w),
        hashInAudit: w.audit.some((a) => a.detail?.userOpHash === h),
      });
      return send(op);
    };
    const v = await w.svc.request('alice');
    expect(seen).toHaveLength(1);
    expect(seen[0]?.hashes).toEqual([v.userOpHash?.toLowerCase()]);
    expect(seen[0]?.audit).toEqual(['faucet.starter.requested', 'faucet.starter.sending']);
    expect(seen[0]?.hashInAudit).toBe(true);
    expect(actions(w)).toEqual(['faucet.starter.requested', 'faucet.starter.sending', 'faucet.starter.submitted']);
  });

  it('a send whose answer is lost is still settled as sent, from the hash recorded before it', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A);
    w.transport.loseAnswer = true;
    const first = await w.svc.request('alice');
    expect(first.state).toBe('pending');
    expect(w.transport.sent).toHaveLength(1);
    const h = sentHash(w);
    expect(first.userOpHash).toBe(h);
    expect(await w.store.submissionsFor('p_alice')).toEqual([h.toLowerCase()]);
    // The operation executes; the bundler has its receipt.
    const tx = w.transport.land(h);
    w.chain.use(FAUCET, starterLaneKey('p_alice'));
    w.transport.loseAnswer = false;
    w.clock.t += 2 * HOUR;
    await w.svc.processDue();
    expect(await w.svc.status('alice')).toMatchObject({ state: 'sent', userOpHash: h, txHash: tx });
    expect(w.transport.sent).toHaveLength(1);
    expect(w.audit.filter((a) => a.detail?.userOpHash === h).map((a) => a.action)).toEqual(['faucet.starter.sending', 'faucet.starter.sent']);
  });

  it('while the audit log cannot be written, nothing is sent', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A);
    // The claim is recorded; the log goes down before the operation's own row.
    const stub = w.transport.sponsorStub.bind(w.transport);
    w.transport.sponsorStub = async (op, ctx) => {
      w.auditDown.on = true;
      return stub(op, ctx);
    };
    expect((await w.svc.request('alice')).state).toBe('pending');
    expect(w.transport.sent).toHaveLength(0);
    w.clock.t += 30_000;
    await w.svc.processDue();
    expect(w.transport.sent).toHaveLength(0);
    expect(actions(w)).toEqual(['faucet.starter.requested']);
    // The log is back: the claim is sent, with its row written first.
    w.transport.sponsorStub = stub;
    w.auditDown.on = false;
    w.clock.t += HOUR;
    await w.svc.processDue();
    expect(w.transport.sent).toHaveLength(1);
    expect(actions(w)).toEqual(['faucet.starter.requested', 'faucet.starter.sending', 'faucet.starter.submitted']);
  });

  it('when the hash cannot be recorded, nothing is sent', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A);
    const record = w.store.recordSubmission.bind(w.store);
    w.store.recordSubmission = async () => {
      throw new Error('store down');
    };
    expect((await w.svc.request('alice')).state).toBe('pending');
    expect(w.transport.sent).toHaveLength(0);
    expect(actions(w)).toEqual(['faucet.starter.requested']);
    w.store.recordSubmission = record;
    w.clock.t += 30_000;
    await w.svc.processDue();
    expect(w.transport.sent).toHaveLength(1);
  });

  it('no claim closes as sent without its audit row', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A);
    const v = await w.svc.request('alice');
    w.transport.land(v.userOpHash as Hex);
    w.chain.use(FAUCET, starterLaneKey('p_alice'));
    w.auditDown.on = true;
    w.clock.t += 30_000;
    await w.svc.processDue();
    expect((await w.svc.status('alice')).state).toBe('pending');
    w.auditDown.on = false;
    w.clock.t += HOUR;
    await w.svc.processDue();
    expect((await w.svc.status('alice')).state).toBe('sent');
    expect(actions(w).at(-1)).toBe('faucet.starter.sent');
  });

  it('a receipt closes a claim only once the lane sequence has moved', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A);
    const v = await w.svc.request('alice');
    w.transport.land(v.userOpHash as Hex); // a receipt, and the lane still reads sequence 0
    w.clock.t += 30_000;
    await w.svc.processDue();
    expect((await w.svc.status('alice')).state).toBe('pending');
    w.transport.land(v.userOpHash as Hex, false);
    w.clock.t += 30_000;
    await w.svc.processDue();
    expect((await w.svc.status('alice')).state).toBe('pending');
    w.transport.land(v.userOpHash as Hex);
    w.chain.use(FAUCET, starterLaneKey('p_alice'));
    w.clock.t += 30_000;
    await w.svc.processDue();
    expect((await w.svc.status('alice')).state).toBe('sent');
    expect(w.transport.sent).toHaveLength(1);
  });

  it('a claim closed without a receipt is looked at again and becomes sent when the receipt appears', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A);
    const v = await w.svc.request('alice');
    w.chain.use(FAUCET, starterLaneKey('p_alice')); // executed; no receipt to show yet
    w.clock.t += 11 * 60_000;
    await w.svc.processDue();
    w.clock.t += HOUR;
    await w.svc.processDue();
    expect(await w.svc.status('alice')).toMatchObject({ state: 'refused', reason: 'executed_unconfirmed' });
    const tx = w.transport.land(v.userOpHash as Hex);
    w.clock.t += DAY + 1;
    await w.svc.processDue();
    expect(await w.svc.status('alice')).toEqual({ state: 'sent', amountWei: AMOUNT.toString(), account: MEMBER_A, userOpHash: v.userOpHash, txHash: tx });
    expect(actions(w).at(-1)).toBe('faucet.starter.sent');
    expect(w.transport.sent).toHaveLength(1);
  });

  it('a claim closed for the member standing is recorded as sent when its operation executed after all', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A);
    const v = await w.svc.request('alice');
    w.persons.set('case-alice', { personId: 'p_alice', status: 'revoked' });
    w.clock.t += 11 * 60_000;
    await w.svc.processDue();
    expect(await w.svc.status('alice')).toMatchObject({ state: 'not_verified', reason: 'person_revoked' });
    // The operation that was already with the bundler executes.
    w.transport.land(v.userOpHash as Hex);
    w.chain.use(FAUCET, starterLaneKey('p_alice'));
    w.clock.t += DAY + 1;
    await w.svc.processDue();
    expect(await w.svc.status('alice')).toMatchObject({ state: 'sent', userOpHash: v.userOpHash });
    expect(w.transport.sent).toHaveLength(1);
  });

  it('a closed claim is looked at for thirty days after its last send, then left alone', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A);
    const v = await w.svc.request('alice');
    w.chain.use(FAUCET, starterLaneKey('p_alice'));
    w.clock.t += 2 * HOUR;
    await w.svc.processDue();
    expect((await w.svc.status('alice')).state).toBe('refused');
    let asked = 0;
    const receipt = w.transport.receipt.bind(w.transport);
    w.transport.receipt = async (h) => (asked++, receipt(h));
    w.clock.t += 29 * DAY;
    await dueNow(w);
    await w.svc.processDue();
    expect(asked).toBe(1);
    w.clock.t += 2 * DAY;
    await dueNow(w);
    w.transport.land(v.userOpHash as Hex);
    await w.svc.processDue();
    expect(asked).toBe(1);
    expect((await w.svc.status('alice')).state).toBe('refused');
  });

  it('a closed claim whose operation reverted frees its budget', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A);
    const v = await w.svc.request('alice');
    w.chain.use(FAUCET, starterLaneKey('p_alice'));
    w.clock.t += 2 * HOUR;
    await w.svc.processDue();
    expect(await w.store.reservedTotalWei()).toBe(AMOUNT);
    w.transport.land(v.userOpHash as Hex, false);
    w.clock.t += DAY + 1;
    await w.svc.processDue();
    expect(await w.svc.status('alice')).toMatchObject({ state: 'refused', reason: 'reverted' });
    expect(await w.store.reservedTotalWei()).toBe(0n);
    expect(w.audit.at(-1)).toMatchObject({ action: 'faucet.starter.refused', detail: { reason: 'reverted', userOpHash: v.userOpHash } });
  });
});

describe('the per-claim ceiling holds wherever an amount is used', () => {
  const storeAmount = (w: World, wei: bigint) =>
    w.pool.query('UPDATE faucet_starter_claims SET amount_wei = $1, next_attempt_at = 0, lease_until = 0', [wei.toString()]);

  it('a stored amount above the compiled ceiling is never sent', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A);
    w.transport.failSend = new Error('down');
    await w.svc.request('alice');
    await storeAmount(w, 4_000n * SALT);
    w.transport.failSend = undefined;
    w.clock.t += 60_000;
    await w.svc.processDue();
    expect(w.transport.sent).toHaveLength(0);
    expect(w.transport.signs).toHaveLength(1); // only the first, honest attempt reached the sponsor
    expect(await w.svc.status('alice')).toMatchObject({ state: 'refused', reason: 'amount_out_of_bounds' });
  });

  it('a stored amount above the configured claim amount is never sent', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A);
    w.transport.failSend = new Error('down');
    await w.svc.request('alice');
    await storeAmount(w, AMOUNT + 1n);
    w.transport.failSend = undefined;
    w.clock.t += 60_000;
    await w.svc.processDue();
    expect(w.transport.sent).toHaveLength(0);
    expect(await w.svc.status('alice')).toMatchObject({ state: 'refused', reason: 'amount_out_of_bounds' });
  });

  it('the operation builder refuses an amount above its bound before anything is sponsored or signed', async () => {
    const chain = new FakeStarterChain();
    const transport = new RecordingTransport();
    const key = attestorKey();
    let signed = 0;
    const counting = { ...key, signMldsa: async (d: Uint8Array, c: string) => (signed++, key.signMldsa(d, c)) };
    const config = { chainId: CHAIN_ID, entryPoint: ENTRY_POINT, faucet: FAUCET, faucetFactoryData: FACTORY_DATA, paymaster: PAYMASTER, signerIndex: 0, maxAmountWei: AMOUNT };
    await expect(buildStarterOp({ config, chain, transport, key: counting }, 'p1', MEMBER_A, AMOUNT + 1n)).rejects.toThrow('bound');
    await expect(buildStarterOp({ config: { ...config, maxAmountWei: MAX_AMOUNT_WEI + 1n }, chain, transport, key: counting }, 'p1', MEMBER_A, MAX_AMOUNT_WEI + 1n)).rejects.toThrow();
    expect(signed).toBe(0);
    expect(transport.stubs).toHaveLength(0);
    expect(() => starterCallData(MEMBER_A, MAX_AMOUNT_WEI + 1n)).toThrow();
    // At the bound: built and signed, and not sent by the builder.
    const built = await buildStarterOp({ config, chain, transport, key: counting }, 'p1', MEMBER_A, AMOUNT);
    expect(built.hash).toBe(hashOf(built.op));
    expect(decodeFunctionData({ abi: ACCOUNT_EXECUTE_ABI, data: built.op.callData as Hex }).args).toEqual([MEMBER_A, AMOUNT, '0x']);
    expect(signed).toBe(1);
    expect(transport.sent).toHaveLength(0);
  });
});

describe('boot: the faucet account has exactly one signer pair, the one in the key files', () => {
  const key = attestorKey();
  const slot = keccak256(toHex(key.mldsaPublicKey));
  const cfg: PqConfigV2 = {
    signers: [slot],
    signerCosigners: [key.cosigner],
    threshold: 1,
    mode: MODE_HYBRID,
    guardians: [],
    guardianCosigners: [],
    guardianThreshold: 0,
    recoveryDelay: 0,
  };
  const userSalt = keccak256('0x5a17');
  const view: AttestorAccountView = { signers: [slot], signerCosigners: [key.cosigner], threshold: 1, mode: 1 };
  const good = { view, currentConfigHash: localConfigHash(cfg), factoryData: createAccountData(cfg, userSalt), key, signerIndex: 0 };
  const other = keccak256('0x1234');

  it('accepts the one-pair hybrid account its creation data describes', () => {
    expect(checkFaucetAccount(good)).toEqual([]);
  });

  it('refuses an account with no signer pair or with more than one', () => {
    expect(checkFaucetAccount({ ...good, view: { ...view, signers: [], signerCosigners: [] } }).length).toBeGreaterThan(0);
    expect(checkFaucetAccount({ ...good, view: { ...view, signers: [slot, other], signerCosigners: [key.cosigner, MEMBER_B] } }).join(' ')).toContain('exactly one');
    expect(checkFaucetAccount({ ...good, view: { ...view, signerCosigners: [key.cosigner, MEMBER_B] } }).join(' ')).toContain('exactly one');
    expect(checkFaucetAccount({ ...good, signerIndex: 1 }).length).toBeGreaterThan(0);
  });

  it('refuses another mode, another threshold, or keys that are not the account signer', () => {
    expect(checkFaucetAccount({ ...good, view: { ...view, mode: 0 } }).length).toBeGreaterThan(0);
    expect(checkFaucetAccount({ ...good, view: { ...view, threshold: 2 } }).length).toBeGreaterThan(0);
    expect(checkFaucetAccount({ ...good, view: { ...view, signers: [other] } }).length).toBeGreaterThan(0);
    expect(checkFaucetAccount({ ...good, view: { ...view, signerCosigners: [MEMBER_B] } }).length).toBeGreaterThan(0);
  });

  it('refuses creation data that carries a second signer pair or any guardian or recovery setting', () => {
    const two = { ...cfg, signers: [slot, other], signerCosigners: [key.cosigner, MEMBER_B] };
    expect(checkFaucetAccount({ ...good, factoryData: createAccountData(two, userSalt), currentConfigHash: localConfigHash(two) }).length).toBeGreaterThan(0);
    const guarded = { ...cfg, guardians: [other, keccak256('0x5678')], guardianCosigners: [MEMBER_B, MEMBER_C], guardianThreshold: 2, recoveryDelay: 14 * 86_400 };
    expect(checkFaucetAccount({ ...good, factoryData: createAccountData(guarded, userSalt), currentConfigHash: localConfigHash(guarded) }).join(' ')).toContain('guardian');
    expect(checkFaucetAccount({ ...good, factoryData: '0xf00d' }).length).toBeGreaterThan(0);
  });

  it('refuses an account whose configuration on chain is no longer the one it was created with', () => {
    expect(checkFaucetAccount({ ...good, currentConfigHash: other }).join(' ')).toContain('configuration');
  });

  it('refuses key files that are also a signer of the attestor account', () => {
    const elsewhere: AttestorAccountView = { signers: [other], signerCosigners: [MEMBER_B], threshold: 1, mode: 1 };
    expect(checkFaucetAccount({ ...good, attestor: elsewhere })).toEqual([]);
    expect(checkFaucetAccount({ ...good, attestor: { ...elsewhere, signers: [slot.toUpperCase().replace('0X', '0x') as Hex] } }).join(' ')).toContain('attestor');
    expect(checkFaucetAccount({ ...good, attestor: { ...elsewhere, signerCosigners: [key.cosigner.toLowerCase() as Address] } }).join(' ')).toContain('attestor');
  });

  it('the faucet key file paths are never the attestor key file paths', () => {
    const env = (over: Record<string, string>): NodeJS.ProcessEnv => ({
      FAUCET_STARTER: 'on',
      FAUCET_STARTER_ACCOUNT: FAUCET,
      FAUCET_STARTER_FACTORY_DATA: FACTORY_DATA,
      FAUCET_STARTER_MLDSA_SEED_FILE: '/run/keys/faucet.seed',
      FAUCET_STARTER_SECP_KEY_FILE: '/run/keys/faucet.key',
      FAUCET_STARTER_AMOUNT_WEI: AMOUNT.toString(),
      FAUCET_STARTER_MAX_PER_DAY: '50',
      FAUCET_STARTER_TOTAL_BUDGET_WEI: (25_000n * SALT).toString(),
      CITRATE_SBT_ADDRESS: getAddress('0x0000000000000000000000000000000000000001'),
      CITRATE_ENTRY_POINT: ENTRY_POINT,
      SBT_MINT_PAYMASTER: PAYMASTER,
      SBT_MINT_BUNDLER_URL: 'https://bundler.example/rpc',
      SBT_MINT_SPONSOR_URL: 'https://bundler.example/paymaster',
      ...over,
    });
    expect(parseStarterEnv(env({ SBT_ATTESTOR_MLDSA_SEED_FILE: '/run/keys/attestor.seed', SBT_ATTESTOR_SECP_KEY_FILE: '/run/keys/attestor.key' }))).not.toBeNull();
    expect(() => parseStarterEnv(env({ SBT_ATTESTOR_MLDSA_SEED_FILE: '/run/keys/faucet.seed' }))).toThrow('attestor');
    expect(() => parseStarterEnv(env({ SBT_ATTESTOR_SECP_KEY_FILE: '/run/keys/faucet.key' }))).toThrow('attestor');
    expect(() => parseStarterEnv(env({ FAUCET_STARTER_SECP_KEY_FILE: '/run/keys/faucet.seed' }))).toThrow('two different files');
  });
});

describe('the pause file fails safe', () => {
  const FILE = '/run/faucet/PAUSE';
  const err = (code: string) => Object.assign(new Error(code), { code });
  /** A file system where each path either answers (a file or a folder) or fails with a code. */
  function fsOf(paths: Record<string, 'file' | 'dir' | string>, unreadable: string[] = []) {
    const lines: string[] = [];
    return {
      lines,
      io: {
        stat(p: string) {
          const v = paths[p];
          if (v === undefined) throw err('ENOENT');
          if (v !== 'file' && v !== 'dir') throw err(v);
          return { isDirectory: () => v === 'dir' };
        },
        access(p: string) {
          if (unreadable.includes(p)) throw err('EACCES');
        },
        log: (l: string) => void lines.push(l),
      },
    };
  }

  it('not paused only when the folder can be read and the file is plainly absent', () => {
    expect(pauseSwitch({ paused: false, pauseFile: FILE }, fsOf({ '/run/faucet': 'dir' }).io)()).toBe(false);
    expect(pauseSwitch({ paused: false, pauseFile: FILE }, fsOf({ '/run/faucet': 'dir', [FILE]: 'file' }).io)()).toBe(true);
    // Anything at the path pauses, whatever it is or holds.
    expect(pauseSwitch({ paused: false, pauseFile: FILE }, fsOf({ '/run/faucet': 'dir', [FILE]: 'dir' }).io)()).toBe(true);
  });

  it('paused when the file or its folder cannot be read', () => {
    expect(pauseSwitch({ paused: false, pauseFile: FILE }, fsOf({ '/run/faucet': 'dir', [FILE]: 'EACCES' }).io)()).toBe(true);
    expect(pauseSwitch({ paused: false, pauseFile: FILE }, fsOf({ '/run/faucet': 'dir', [FILE]: 'EIO' }).io)()).toBe(true);
    expect(pauseSwitch({ paused: false, pauseFile: FILE }, fsOf({}).io)()).toBe(true); // the folder is not there (not mounted)
    expect(pauseSwitch({ paused: false, pauseFile: FILE }, fsOf({ '/run/faucet': 'file' }).io)()).toBe(true);
    expect(pauseSwitch({ paused: false, pauseFile: FILE }, fsOf({ '/run/faucet': 'EACCES' }).io)()).toBe(true);
    expect(pauseSwitch({ paused: false, pauseFile: FILE }, fsOf({ '/run/faucet': 'dir' }, ['/run/faucet']).io)()).toBe(true);
  });

  it('logs one line each time the switch changes, and none while it stays', () => {
    const paths: Record<string, string> = { '/run/faucet': 'dir' };
    const f = fsOf(paths);
    const sw = pauseSwitch({ paused: false, pauseFile: FILE }, f.io);
    sw();
    sw();
    expect(f.lines).toHaveLength(0);
    paths[FILE] = 'file';
    sw();
    sw();
    expect(f.lines).toHaveLength(1);
    expect(f.lines[0]).toContain('paused');
    delete paths[FILE];
    sw();
    expect(f.lines).toHaveLength(2);
    delete paths['/run/faucet'];
    sw();
    sw();
    expect(f.lines).toHaveLength(3);
    expect(f.lines[2]).toContain('cannot be read');
  });

  it('the boot refuses a pause file whose folder is not a readable folder', () => {
    const dir = mkdtempSync(join(tmpdir(), 'faucet-pause-'));
    try {
      expect(() => checkPauseFolder(join(dir, 'PAUSE'))).not.toThrow();
      expect(() => checkPauseFolder(join(dir, 'missing', 'PAUSE'))).toThrow('FAUCET_STARTER_PAUSE_FILE');
      writeFileSync(join(dir, 'plain'), '');
      expect(() => checkPauseFolder(join(dir, 'plain', 'PAUSE'))).toThrow('FAUCET_STARTER_PAUSE_FILE');
      expect(() => checkPauseFolder(FILE, fsOf({ '/run/faucet': 'dir' }, ['/run/faucet']).io)).toThrow('FAUCET_STARTER_PAUSE_FILE');
      expect(() => checkPauseFolder(undefined)).not.toThrow();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('with the real file system: present pauses, absent does not, a missing folder pauses', () => {
    const dir = mkdtempSync(join(tmpdir(), 'faucet-pause-'));
    try {
      const lines: string[] = [];
      const sw = pauseSwitch({ paused: false, pauseFile: join(dir, 'PAUSE') }, { log: (l) => void lines.push(l) });
      expect(sw()).toBe(false);
      writeFileSync(join(dir, 'PAUSE'), 'anything at all');
      expect(sw()).toBe(true);
      rmSync(join(dir, 'PAUSE'));
      expect(sw()).toBe(false);
      rmSync(dir, { recursive: true, force: true });
      expect(sw()).toBe(true);
      expect(lines).toHaveLength(3);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('a sponsor that is limiting the faucet is its own reason', () => {
  it('a limit answer waits for the time the sponsor names and shows in the row', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A);
    w.transport.sponsorError = new RpcError(-32005, 'pm_getPaymasterStubData: locked_out', { retryAfterSec: 1800 });
    expect(await w.svc.request('alice')).toMatchObject({ state: 'pending', reason: 'sponsor_busy' });
    expect(w.transport.sent).toHaveLength(0);
    expect((await w.store.getBySub('alice'))?.nextAttemptAt).toBe(NOW + 1_800_000);
    // Another sponsor failure stays a transient one.
    const x = await world();
    await member(x, 'alice', MEMBER_A);
    x.transport.sponsorError = new RpcError(-32000, 'pm_getPaymasterStubData: kyc_refused');
    expect(await x.svc.request('alice')).toMatchObject({ state: 'pending', reason: 'transient: RpcError' });
    // A limit answer without a time, or with an absurd one, still waits a bounded time.
    const y = await world();
    await member(y, 'alice', MEMBER_A);
    y.transport.sponsorError = new RpcError(-32005, 'pm_getPaymasterStubData: rate_limited', { retryAfterSec: 10 ** 12 });
    expect(await y.svc.request('alice')).toMatchObject({ state: 'pending', reason: 'sponsor_busy' });
    const next = (await y.store.getBySub('alice'))?.nextAttemptAt ?? 0;
    expect(next).toBeGreaterThan(NOW);
    expect(next).toBeLessThanOrEqual(NOW + 6 * HOUR);
  });

  it('the JSON-RPC client keeps the data of an error answer', async () => {
    const f = (async () => new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, error: { code: -32005, message: 'locked_out', data: { retryAfterSec: 60 } } }))) as unknown as typeof fetch;
    const e = await jsonRpc('https://bundler.example/paymaster', { fetchImpl: f })('pm_getPaymasterData', []).catch((x: unknown) => x);
    expect(e).toBeInstanceOf(RpcError);
    expect((e as RpcError).code).toBe(-32005);
    expect((e as RpcError).data).toEqual({ retryAfterSec: 60 });
  });
});

describe('the daily and lifetime gates', () => {
  it('the daily cap counts sends, so a backlog is not sent inside one day', async () => {
    const w = await world({ maxPerDay: 1 });
    await member(w, 'alice', MEMBER_A);
    await member(w, 'bob', MEMBER_B);
    w.transport.failSend = new Error('down');
    await w.svc.request('alice');
    w.clock.t += DAY + 1;
    await w.svc.request('bob');
    expect(w.transport.sent).toHaveLength(0);
    w.transport.failSend = undefined;
    await dueNow(w);
    w.clock.t += 60_000;
    await w.svc.processDue();
    expect(w.transport.sent).toHaveLength(1);
    const rows = [await w.store.getBySub('alice'), await w.store.getBySub('bob')];
    expect(rows.filter((r) => r?.reason === 'daily_limit')).toHaveLength(1);
    const first = rows.find((r) => r?.status === 'submitted');
    const waiting = rows.find((r) => r?.reason === 'daily_limit');
    // The first one is paid; the other is sent when the day has passed.
    w.transport.land(sentHash(w));
    w.chain.use(FAUCET, starterLaneKey(first?.personId as string));
    w.clock.t += DAY + 1;
    await dueNow(w);
    await w.svc.processDue();
    expect(w.transport.sent).toHaveLength(2);
    expect(BigInt(w.transport.sent[1]?.nonce as string)).toBe(starterLaneKey(waiting?.personId as string) << 64n);
  });

  it('a resend takes its place in the day again', async () => {
    const w = await world({ maxPerDay: 1 });
    await member(w, 'alice', MEMBER_A);
    await member(w, 'bob', MEMBER_B);
    await w.svc.request('alice');
    w.clock.t += DAY + 1;
    expect((await w.svc.request('bob')).userOpHash).toBeDefined(); // the window is open for bob
    // Alice's operation was lost; her resend waits for bob's day.
    await dueNow(w);
    await w.svc.processDue();
    expect(w.transport.sent).toHaveLength(2);
    expect(await w.store.getBySub('alice')).toMatchObject({ reason: 'daily_limit' });
  });

  it('the store takes the place and checks both gates inside one locked transaction', async () => {
    const pool = memPool();
    const s = new PgStarterClaimStore(pool);
    await s.ensureSchema();
    for (const [p, acct] of [['p1', MEMBER_A], ['p2', MEMBER_B], ['p3', MEMBER_C]] as const) {
      await s.insertIfAbsent({ personId: p, sub: `s-${p}`, account: acct, amountWei: AMOUNT }, 10);
    }
    const lim = { since: 0, maxPerDay: 2, totalBudgetWei: 2n * AMOUNT };
    pool.statements.length = 0;
    expect(await s.reserve('p1', 100, lim)).toBeNull();
    const lock = pool.statements.findIndex((q) => q.includes('pg_advisory_xact_lock'));
    expect(pool.statements[0]).toBe('BEGIN');
    expect(lock).toBe(1);
    expect(pool.statements.at(-1)).toBe('COMMIT');
    expect(await s.get('p1')).toMatchObject({ reservedAt: 100, daySlotAt: 100 });
    expect(await s.reserve('p2', 200, lim)).toBeNull();
    // The day is full for a third person, not for a person who already holds a place in it.
    expect(await s.reserve('p3', 300, lim)).toBe('daily_limit');
    expect(await s.reserve('p1', 300, lim)).toBeNull();
    expect(await s.get('p1')).toMatchObject({ reservedAt: 100, daySlotAt: 300 });
    expect(await s.get('p3')).toMatchObject({ reservedAt: undefined, daySlotAt: undefined });
    // The window has moved on, and the lifetime budget is spent.
    expect(await s.reserve('p3', 400, { ...lim, since: 350 })).toBe('faucet_empty');
    expect(await s.countSendsSince(250)).toBe(1);
    expect(await s.countSendsSince(0)).toBe(2);
    // A failure inside the transaction rolls it back and releases the connection.
    pool.statements.length = 0;
    await expect(s.reserve('nobody', 500, lim)).rejects.toThrow();
    expect(pool.statements.at(-1)).toBe('ROLLBACK');
    expect(await s.reserve('p2', 600, lim)).toBeNull();
  });

  it('only sends the bundler accepted count toward the per-person bound; every recorded hash is kept', async () => {
    const s = new PgStarterClaimStore(memPool());
    await s.ensureSchema();
    const h1 = `0x${'11'.repeat(32)}` as Hex;
    const h2 = `0x${'22'.repeat(32)}` as Hex;
    await s.recordSubmission(h1, 'p1', 100);
    await s.recordSubmission(h2, 'p1', 200);
    expect(await s.submissionsFor('p1')).toEqual([h2, h1]);
    expect(await s.countSubmissionsFor('p1')).toBe(0);
    await s.markAccepted(h2, 'p1', 200);
    expect(await s.countSubmissionsFor('p1')).toBe(1);
  });

  it('a bundler outage does not close a claim: sends that failed do not count toward the bound', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A);
    w.transport.failSend = new Error('down');
    await w.svc.request('alice');
    for (let i = 0; i < 8; i++) {
      await dueNow(w);
      w.clock.t += 60_000;
      await w.svc.processDue();
    }
    expect((await w.svc.status('alice')).state).toBe('pending');
    w.transport.failSend = undefined;
    await dueNow(w);
    await w.svc.processDue();
    expect(w.transport.sent).toHaveLength(1);
  });
});

describe('a claim closed for a member-side reason answers the member-side state at once', () => {
  it('the request that closes it and the next read agree', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A);
    await w.svc.request('alice');
    w.chain.tokens.set(MEMBER_A.toLowerCase(), 0n); // the membership token is gone
    w.clock.t += 11 * 60_000;
    const closing = await w.svc.request('alice');
    expect(closing).toMatchObject({ state: 'not_member', account: MEMBER_A });
    expect(await w.svc.status('alice')).toMatchObject({ state: 'not_member', account: MEMBER_A });
    expect(w.transport.sent).toHaveLength(1);
  });

  it('a verification reason answers not_verified with its reason', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A);
    await w.svc.request('alice');
    w.persons.set('case-alice', { personId: 'p_alice', status: 'revoked' });
    w.clock.t += 11 * 60_000;
    expect(await w.svc.request('alice')).toMatchObject({ state: 'not_verified', reason: 'person_revoked' });
    expect(await w.svc.status('alice')).toMatchObject({ state: 'not_verified', reason: 'person_revoked' });
  });

  it('a closure for review still answers refused', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A);
    const v = await w.svc.request('alice');
    w.transport.land(v.userOpHash as Hex, false);
    w.chain.use(FAUCET, starterLaneKey('p_alice'));
    w.clock.t += 30_000;
    expect(await w.svc.request('alice')).toMatchObject({ state: 'refused', reason: 'reverted' });
  });
});

describe('a receipt read the bundler answers without a receipt', () => {
  const NEW_FEE = async () => ({ maxFeePerGas: 3_000_000_000n, maxPriorityFeePerGas: 1_000_000_000n });
  /** A claim with two recorded operations on the same lane sequence (the second after the resend window). */
  const twice = async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A);
    await w.svc.request('alice');
    w.chain.fees = NEW_FEE;
    w.clock.t += 11 * 60_000;
    await w.svc.processDue();
    expect(w.transport.sent).toHaveLength(2);
    const [first, second] = [sentHash(w, 0), sentHash(w, 1)];
    expect(second).not.toBe(first);
    expect(w.transport.sent[1]?.nonce).toBe(w.transport.sent[0]?.nonce);
    // The store hands the latest recorded hash over first.
    expect(await w.store.submissionsFor('p_alice')).toEqual([second.toLowerCase(), first.toLowerCase()]);
    return { w, first, second };
  };
  const signed = (w: World) => ({ sent: w.transport.sent.length, signs: w.transport.signs.length, stubs: w.transport.stubs.length });

  for (const word of ['op_unknown', 'op_dropped', 'bundle_refused', 'op_something_new']) {
    it(`${word} for one recorded operation does not hide the receipt of another: the claim is recorded as sent`, async () => {
      const { w, first, second } = await twice();
      const before = signed(w);
      w.transport.receiptErrors.set(second.toLowerCase(), bundlerNoReceipt(word));
      const tx = w.transport.land(first);
      w.chain.use(FAUCET, starterLaneKey('p_alice'));
      w.clock.t += 30_000;
      await w.svc.processDue();
      expect(await w.svc.status('alice')).toEqual({ state: 'sent', amountWei: AMOUNT.toString(), account: MEMBER_A, userOpHash: first, txHash: tx });
      expect(actions(w).at(-1)).toBe('faucet.starter.sent');
      expect(signed(w)).toEqual(before);
    });
  }

  it('the receipt is found whichever recorded operation the bundler has no record of', async () => {
    const { w, first, second } = await twice();
    w.transport.receiptErrors.set(first.toLowerCase(), bundlerNoReceipt('op_unknown'));
    const tx = w.transport.land(second);
    w.chain.use(FAUCET, starterLaneKey('p_alice'));
    w.clock.t += 30_000;
    await w.svc.processDue();
    expect(await w.svc.status('alice')).toMatchObject({ state: 'sent', userOpHash: second, txHash: tx });
    expect(w.transport.sent).toHaveLength(2);
  });

  it('a reverted receipt behind a no-record answer closes the claim for review as before', async () => {
    const { w, first, second } = await twice();
    w.transport.receiptErrors.set(second.toLowerCase(), bundlerNoReceipt('op_dropped'));
    w.transport.land(first, false);
    w.chain.use(FAUCET, starterLaneKey('p_alice'));
    w.clock.t += 30_000;
    await w.svc.processDue();
    expect(await w.svc.status('alice')).toMatchObject({ state: 'refused', reason: 'reverted', userOpHash: first });
    expect(w.transport.sent).toHaveLength(2);
  });

  it('no record of any recorded operation is not a payment and not a failure: the claim waits, closes for review, and nothing is sent', async () => {
    const { w, first } = await twice();
    const before = signed(w);
    w.transport.receiptError = bundlerNoReceipt('op_unknown');
    w.chain.use(FAUCET, starterLaneKey('p_alice'));
    w.clock.t += 30_000;
    await w.svc.processDue();
    const waiting = await w.store.get('p_alice');
    expect(waiting).toMatchObject({ status: 'submitted', attempts: 2, nextAttemptAt: w.clock.t + 30_000 });
    expect(waiting?.reason).toBeUndefined();
    expect(w.transport.receiptReads).toHaveLength(2); // every recorded operation was asked for
    w.clock.t += HOUR;
    await w.svc.processDue();
    expect(await w.svc.status('alice')).toMatchObject({ state: 'refused', reason: 'executed_unconfirmed' });
    expect(signed(w)).toEqual(before);
    // The first operation's receipt shows up later (the bundler found its event): recorded as sent.
    w.transport.receiptError = undefined;
    w.transport.receiptErrors.set(sentHash(w, 1).toLowerCase(), bundlerNoReceipt('op_unknown'));
    const tx = w.transport.land(first);
    w.clock.t += HOUR + 1;
    await w.svc.processDue();
    expect(await w.svc.status('alice')).toMatchObject({ state: 'sent', userOpHash: first, txHash: tx });
    expect(signed(w)).toEqual(before);
  });

  it('a no-record answer never leads to a send: receipts are not read while the lane is at sequence 0, and nothing is signed once it has moved', async () => {
    const w = await world();
    await member(w, 'alice', MEMBER_A);
    await w.svc.request('alice');
    const before = signed(w);
    expect(before.sent).toBe(1);
    w.transport.receiptError = bundlerNoReceipt('op_dropped');
    w.clock.t += 5 * 60_000;
    await w.svc.processDue();
    expect(w.transport.sent).toHaveLength(1); // inside the resend window, whatever the bundler says
    expect(w.transport.receiptReads).toHaveLength(0);
    w.chain.use(FAUCET, starterLaneKey('p_alice'));
    for (let i = 0; i < 6; i++) {
      w.clock.t += 11 * 60_000;
      await w.svc.processDue();
      await dueNow(w);
    }
    expect(signed(w)).toEqual(before);
    expect(await w.svc.status('alice')).toMatchObject({ state: 'refused', reason: 'executed_unconfirmed' });
  });

  it('a bundler that answers null for an operation it does not hold keeps working', async () => {
    const { w, first } = await twice();
    const tx = w.transport.land(first); // the latest recorded hash reads null, the earlier one has the receipt
    w.chain.use(FAUCET, starterLaneKey('p_alice'));
    w.clock.t += 30_000;
    await w.svc.processDue();
    expect(await w.svc.status('alice')).toMatchObject({ state: 'sent', userOpHash: first, txHash: tx });
  });

  it('any other bundler error on the read is still a failure of that step: nothing settles until the read works', async () => {
    const { w, first, second } = await twice();
    w.transport.receiptErrors.set(second.toLowerCase(), new RpcError(-32603, 'eth_getUserOperationReceipt: internal error: op_unknown'));
    w.transport.land(first);
    w.chain.use(FAUCET, starterLaneKey('p_alice'));
    w.clock.t += 30_000;
    await w.svc.processDue();
    expect(await w.store.get('p_alice')).toMatchObject({ status: 'submitted', reason: 'transient: RpcError' });
    w.transport.receiptErrors.clear();
    await dueNow(w);
    await w.svc.processDue();
    expect(await w.svc.status('alice')).toMatchObject({ state: 'sent', userOpHash: first });
    expect(w.transport.sent).toHaveLength(2);
  });
});
