/**
 * TEST ONLY: doubles for the starter claim (Rule 1: fixtures, never evidence of a deployed
 * chain). The chain double models what the service relies on: code and member tokens at the
 * recipient, the faucet balance, and EntryPoint 2D nonces. Keys are generated per run.
 */
import { DataType, newDb } from 'pg-mem';
import { getAddress, keccak256, type Address, type Hex } from 'viem';

import type { KycCase } from '../../src/kyc-cases-pg.js';
import { InMemoryPqAccountBindingStore } from '../../src/pq-account/service.js';
import type { GasEstimate, SponsorFields, UserOpReceipt, UserOpTransport } from '../../src/sbt/chain.js';
import { userOpHash, type UserOp } from '../../src/sbt/userop.js';
import { StarterClaimService, type StarterChain, type StarterClaimConfig } from '../../src/faucet/starter-claim.js';
import { PgStarterClaimStore } from '../../src/faucet/starter-store-pg.js';
import { attestorKey } from '../sbt/doubles.js';

export const ENTRY_POINT = getAddress('0x0000000071727De22E5E9d8BAf0edAc6f37da032');
export const FAUCET = getAddress('0xFa0ce70000000000000000000000000000000001');
export const PAYMASTER = getAddress('0x9a70000000000000000000000000000000000001');
export const SBT = getAddress('0x5b70000000000000000000000000000000000001');
export const CHAIN_ID = 40204;
export const FACTORY_DATA = '0xf00d' as Hex;
export const NOW = 1_900_000_000_000;
export const SALT = 10n ** 18n;
export const AMOUNT = 25n * SALT;
export const MEMBER_A = getAddress('0xA000000000000000000000000000000000000001');
export const MEMBER_B = getAddress('0xB000000000000000000000000000000000000002');
export const MEMBER_C = getAddress('0xC000000000000000000000000000000000000003');

export function fromRpc(o: Record<string, unknown>): UserOp {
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
export const hashOf = (o: Record<string, unknown>): Hex => userOpHash(fromRpc(o), ENTRY_POINT, CHAIN_ID);

/**
 * An in-memory Postgres pool. The in-memory engine has one connection and no advisory locks, so
 * the lock function the store takes around its gates is registered as a no-op here; the statements
 * of every transaction are recorded so a test can see the lock being asked for.
 */
export interface MemPool {
  query(text: string, params?: unknown[]): Promise<{ rows: unknown[] }>;
  connect(): Promise<{ query(text: string, params?: unknown[]): Promise<{ rows: unknown[] }>; release(): void }>;
  /** Every statement run on a connection taken with `connect` (the transactions), in order. */
  statements: string[];
}

export function memPool(): MemPool {
  const db = newDb();
  db.public.registerFunction({ name: 'pg_advisory_xact_lock', args: [DataType.bigint], returns: DataType.bool, implementation: () => true });
  const raw = new (db.adapters.createPg().Pool)() as Omit<MemPool, 'statements'>;
  const statements: string[] = [];
  return {
    statements,
    query: (text, params) => raw.query(text, params),
    async connect() {
      const c = await raw.connect();
      return {
        query(text, params) {
          statements.push(text);
          return c.query(text, params);
        },
        release: () => c.release(),
      };
    },
  };
}

export class FakeStarterChain implements StarterChain {
  code = new Map<string, Hex>();
  tokens = new Map<string, bigint>();
  balances = new Map<string, bigint>();
  /** `${sender}:${key}` -> sequence. */
  sequences = new Map<string, bigint>();
  failReads = false;
  private must() {
    if (this.failReads) throw new Error('rpc down');
  }
  async memberTokens(a: Address) {
    this.must();
    return this.tokens.get(a.toLowerCase()) ?? 0n;
  }
  async getCode(a: Address) {
    this.must();
    return this.code.get(a.toLowerCase()) ?? '0x';
  }
  async getBalance(a: Address) {
    this.must();
    return this.balances.get(a.toLowerCase()) ?? 0n;
  }
  async getNonce(sender: Address, key: bigint) {
    this.must();
    return (key << 64n) | (this.sequences.get(`${sender.toLowerCase()}:${key}`) ?? 0n);
  }
  async fees() {
    return { maxFeePerGas: 1_000_000_000n, maxPriorityFeePerGas: 1_000_000_000n };
  }
  /** A deployed member account holding one membership token. */
  member(a: Address) {
    this.code.set(a.toLowerCase(), '0x363d3d37');
    this.tokens.set(a.toLowerCase(), 1n);
  }
  /** The EntryPoint consumed sequence 0 of this lane. */
  use(sender: Address, key: bigint) {
    this.sequences.set(`${sender.toLowerCase()}:${key}`, 1n);
  }
}

/** Records every bundler/sponsor call; answers like the bundler and the ERC-7677 sponsor. */
export class RecordingTransport implements UserOpTransport {
  stubs: { op: Record<string, unknown>; ctx: unknown }[] = [];
  signs: { op: Record<string, unknown>; ctx: unknown }[] = [];
  estimates: Record<string, unknown>[] = [];
  sent: Record<string, unknown>[] = [];
  receipts = new Map<string, UserOpReceipt>();
  /** What the bundler answers to a receipt read of one hash, or of every hash, instead of a receipt or null. */
  receiptErrors = new Map<string, Error>();
  receiptError: Error | undefined;
  /** Every hash a receipt was asked for, in order. */
  receiptReads: Hex[] = [];
  failSend: Error | undefined;
  /** The bundler takes the operation and its answer never arrives. */
  loseAnswer = false;
  /** What the sponsor answers instead of signing. */
  sponsorError: Error | undefined;
  wrongHash = false;
  paymaster: Address = PAYMASTER;
  /** 8 bytes, 4 of them zero. */
  stubData = '0x00ff00ff00ff00ff' as Hex;
  async sponsorStub(op: Record<string, unknown>, ctx: unknown): Promise<SponsorFields> {
    if (this.sponsorError) throw this.sponsorError;
    this.stubs.push({ op, ctx });
    return { paymaster: this.paymaster, paymasterData: this.stubData, paymasterVerificationGasLimit: 150_000n, paymasterPostOpGasLimit: 0n };
  }
  async sponsorSign(op: Record<string, unknown>, ctx: unknown): Promise<SponsorFields> {
    if (this.sponsorError) throw this.sponsorError;
    this.signs.push({ op, ctx });
    return { paymaster: this.paymaster, paymasterData: `0x${'ab'.repeat(40)}` as Hex, paymasterVerificationGasLimit: 150_000n, paymasterPostOpGasLimit: 0n };
  }
  async estimate(op: Record<string, unknown>): Promise<GasEstimate> {
    this.estimates.push(op);
    return { callGasLimit: 100_000n, verificationGasLimit: 1_000_000n, preVerificationGas: 200_000n };
  }
  async send(op: Record<string, unknown>): Promise<Hex> {
    if (this.failSend) throw this.failSend;
    this.sent.push(op);
    if (this.loseAnswer) throw new Error('timeout');
    return this.wrongHash ? (`0x${'00'.repeat(32)}` as Hex) : hashOf(op);
  }
  async receipt(h: Hex): Promise<UserOpReceipt | null> {
    this.receiptReads.push(h);
    const e = this.receiptErrors.get(h.toLowerCase()) ?? this.receiptError;
    if (e) throw e;
    return this.receipts.get(h.toLowerCase()) ?? null;
  }
  land(h: Hex, success = true, txHash: Hex = keccak256(h)) {
    this.receipts.set(h.toLowerCase(), { success, txHash });
    return txHash;
  }
}

export interface World {
  svc: StarterClaimService;
  chain: FakeStarterChain;
  transport: RecordingTransport;
  store: PgStarterClaimStore;
  audit: { actor: string; action: string; detail?: Record<string, unknown> }[];
  cases: Map<string, KycCase>;
  adult: Map<string, 'adult' | 'minor' | 'unknown'>;
  persons: Map<string, { personId: string; status: 'live' | 'revoked' }>;
  accounts: InMemoryPqAccountBindingStore;
  clock: { t: number };
  pause: { on: boolean };
  /** While on, every audit append fails. */
  auditDown: { on: boolean };
  pool: ReturnType<typeof memPool>;
  key: ReturnType<typeof attestorKey>;
  config: StarterClaimConfig;
}

export function verifiedCase(sub: string, over: Partial<KycCase> = {}): KycCase {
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

export async function world(over: Partial<StarterClaimConfig> = {}): Promise<World> {
  const key = attestorKey();
  const chain = new FakeStarterChain();
  chain.balances.set(FAUCET.toLowerCase(), 5_000n * SALT);
  const transport = new RecordingTransport();
  const pool = memPool();
  const store = new PgStarterClaimStore(pool);
  await store.ensureSchema();
  const audit: World['audit'] = [];
  const auditDown = { on: false };
  const cases = new Map<string, KycCase>();
  const adult = new Map<string, 'adult' | 'minor' | 'unknown'>();
  const persons = new Map<string, { personId: string; status: 'live' | 'revoked' }>();
  const accounts = new InMemoryPqAccountBindingStore();
  const clock = { t: NOW };
  const pause = { on: false };
  const config: StarterClaimConfig = {
    chainId: CHAIN_ID,
    entryPoint: ENTRY_POINT,
    faucet: FAUCET,
    faucetFactoryData: FACTORY_DATA,
    paymaster: PAYMASTER,
    signerIndex: 0,
    amountWei: AMOUNT,
    maxPerDay: 50,
    totalBudgetWei: 25_000n * SALT,
    ...over,
  };
  const svc = new StarterClaimService({
    config,
    cases: {
      getLatestCaseForUser: async (sub) => cases.get(sub),
      getAdultCheck: async (id) => adult.get(id) ?? null,
    },
    dedup: { caseBinding: async (id) => persons.get(id) ?? null },
    accounts,
    store,
    chain,
    transport,
    key,
    audit: {
      record: async (e) => {
        if (auditDown.on) throw new Error('audit log down');
        audit.push(e);
      },
    },
    paused: () => pause.on,
    now: () => clock.t,
  });
  return { svc, chain, transport, store, audit, cases, adult, persons, accounts, clock, pause, auditDown, pool, key, config };
}

/** A verified adult with a live person, a bound and deployed PQAccount and a membership token. */
export async function member(w: World, sub: string, account: Address, personId = `p_${sub}`, chainId = CHAIN_ID) {
  w.cases.set(sub, verifiedCase(sub));
  w.adult.set(`case-${sub}`, 'adult');
  w.persons.set(`case-${sub}`, { personId, status: 'live' });
  w.chain.member(account);
  await w.accounts.putIfAbsent({
    sub,
    account,
    configHash: keccak256('0x01'),
    chainId,
    factory: FAUCET,
    userSalt: keccak256('0x02'),
    config: '0x',
    createdAt: 1,
  });
}
