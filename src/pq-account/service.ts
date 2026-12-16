/**
 * Binding a new user's hybrid PQAccount to their identity (CUTOVER G-3).
 *
 * DATA SOURCES (Rule 7):
 *  - the binding table `pq_account_binding` (Postgres, DATABASE_URL; one PQAccount per
 *    identity, one identity per account): written here, read by GET /aa/pq-account;
 *  - the chain (eth_getCode, PQAccount.isValidSignature by eth_call) through the
 *    PqAccountReader the recovery service already uses, against CITRATE_PQ_ACCOUNT_RPC_URL;
 *  - the wallet registry + user store: the bound account becomes the identity's canonical
 *    wallet and `primaryWallet`, so the `wallet_address` claim names the PQAccount.
 * Nothing here holds or sees a private key.
 */
import { getAddress, isHex, type Address, type Hex } from 'viem';

import { decodeConfigV2, localConfigHash, type PqConfigV2 } from '../pq-recovery/config-v2.js';
import {
  MAX_BIND_TTL_SEC,
  bindingHash,
  checkNewUserConfig,
  createAccountData,
  predictPqAccount,
  verifyCounterfactual1271,
  type NewAccountRefusal,
} from './account.js';
import { pgPoolOptions, serializeSchema } from '../pg-schema.js';

export interface PqAccountBinding {
  sub: string;
  account: Address;
  configHash: Hex;
  chainId: number;
  factory: Address;
  userSalt: Hex;
  /** abi.encode(cfg) of the creation config (what the factory's CREATE2 salt commits to). */
  config: Hex;
  createdAt: number;
}

export interface PqAccountBindingStore {
  get(sub: string): Promise<PqAccountBinding | null>;
  getByAccount(account: Address): Promise<PqAccountBinding | null>;
  /** Inserts unless `sub` or `account` is already bound; returns the row that now holds. */
  putIfAbsent(b: PqAccountBinding): Promise<PqAccountBinding>;
}

export class InMemoryPqAccountBindingStore implements PqAccountBindingStore {
  private bySub = new Map<string, PqAccountBinding>();
  async get(sub: string) {
    return this.bySub.get(sub) ?? null;
  }
  async getByAccount(account: Address) {
    for (const b of this.bySub.values()) if (b.account.toLowerCase() === account.toLowerCase()) return b;
    return null;
  }
  async putIfAbsent(b: PqAccountBinding) {
    const mine = this.bySub.get(b.sub);
    if (mine) return mine;
    const other = await this.getByAccount(b.account);
    if (other) return other;
    this.bySub.set(b.sub, b);
    return b;
  }
}

export interface PgLike {
  query(text: string, params?: unknown[]): Promise<{ rows: unknown[] }>;
}

const TABLE = `CREATE TABLE pq_account_binding (
  sub         text PRIMARY KEY,
  account     text NOT NULL UNIQUE,
  config_hash text NOT NULL,
  chain_id    integer NOT NULL,
  factory     text NOT NULL,
  user_salt   text NOT NULL,
  config      text NOT NULL,
  created_at  bigint NOT NULL
)`;

interface Row {
  sub: string;
  account: string;
  config_hash: string;
  chain_id: number;
  factory: string;
  user_salt: string;
  config: string;
  created_at: string | number;
}

function fromRow(r: Row): PqAccountBinding {
  return {
    sub: r.sub,
    account: getAddress(r.account),
    configHash: r.config_hash as Hex,
    chainId: Number(r.chain_id),
    factory: getAddress(r.factory),
    userSalt: r.user_salt as Hex,
    config: r.config as Hex,
    createdAt: Number(r.created_at),
  };
}

export class PgPqAccountBindingStore implements PqAccountBindingStore {
  constructor(private readonly pool: PgLike) {}

  static async connect(databaseUrl: string): Promise<PgPqAccountBindingStore> {
    const { Pool } = await import('pg');
    const s = new PgPqAccountBindingStore(new Pool(pgPoolOptions(databaseUrl)));
    await s.ensureSchema();
    return s;
  }

  async ensureSchema(): Promise<void> {
    await serializeSchema(async () => {
      const exists = await this.pool.query('SELECT 1 FROM information_schema.tables WHERE table_name = $1 LIMIT 1', ['pq_account_binding']);
      if (exists.rows.length === 0) await this.pool.query(TABLE);
    });
  }

  async get(sub: string) {
    const r = await this.pool.query('SELECT * FROM pq_account_binding WHERE sub = $1', [sub]);
    return r.rows[0] ? fromRow(r.rows[0] as Row) : null;
  }

  async getByAccount(account: Address) {
    const r = await this.pool.query('SELECT * FROM pq_account_binding WHERE account = $1', [account.toLowerCase()]);
    return r.rows[0] ? fromRow(r.rows[0] as Row) : null;
  }

  async putIfAbsent(b: PqAccountBinding) {
    await this.pool.query(
      `INSERT INTO pq_account_binding (sub, account, config_hash, chain_id, factory, user_salt, config, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT DO NOTHING`,
      [b.sub, b.account.toLowerCase(), b.configHash, b.chainId, b.factory.toLowerCase(), b.userSalt, b.config, b.createdAt],
    );
    return (await this.get(b.sub)) ?? (await this.getByAccount(b.account)) ?? b;
  }
}

export interface PqAccountChain {
  getCode(account: Address): Promise<Hex>;
  /** ERC-1271 on the deployed account: true only for the magic value. */
  isValidSignature(account: Address, hash: Hex, signature: Hex): Promise<boolean>;
}

export interface PqAccountServiceDeps {
  factory: Address;
  implementation: Address;
  chainId: number;
  store: PqAccountBindingStore;
  chain: PqAccountChain;
  /** Makes `account` the identity's canonical wallet + primaryWallet (wallet registry + user store). */
  bindWallet(sub: string, account: Address): Promise<void>;
  now?: () => number;
}

export type BindRefusal =
  | NewAccountRefusal
  | 'bad_request'
  | 'binding_expired'
  | 'signature_invalid'
  | 'already_bound_to_another_account'
  | 'account_bound_to_another_identity';

export class PqAccountRefusal extends Error {
  constructor(readonly code: BindRefusal, readonly status: number) {
    super(code);
    this.name = 'PqAccountRefusal';
  }
}

export interface BindRequest {
  config: unknown;
  userSalt: unknown;
  expiresAt: unknown;
  signature: unknown;
}

export interface BindResult {
  account: Address;
  configHash: Hex;
  chainId: number;
  factory: Address;
  factoryData: Hex;
  deployed: boolean;
  warnings: string[];
}

export class PqAccountService {
  constructor(private readonly deps: PqAccountServiceDeps) {}

  private now(): number {
    return Math.floor((this.deps.now ?? Date.now)() / 1000);
  }

  view(b: PqAccountBinding, deployed: boolean): BindResult {
    const cfg = decodeConfigV2(b.config);
    return {
      account: b.account,
      configHash: b.configHash,
      chainId: b.chainId,
      factory: b.factory,
      factoryData: createAccountData(cfg, b.userSalt),
      deployed,
      warnings: cfg.guardians.length === 0 ? ['no_guardians'] : [],
    };
  }

  async get(sub: string): Promise<BindResult | null> {
    const b = await this.deps.store.get(sub);
    if (!b) return null;
    return this.view(b, !/^0x0*$/.test(await this.deps.chain.getCode(b.account)));
  }

  async bind(sub: string, req: BindRequest): Promise<BindResult> {
    const { factory, implementation, chainId } = this.deps;
    if (typeof req.config !== 'string' || typeof req.userSalt !== 'string' || typeof req.signature !== 'string') {
      throw new PqAccountRefusal('bad_request', 400);
    }
    if (!/^0x[0-9a-fA-F]{64}$/.test(req.userSalt) || !isHex(req.signature, { strict: true })) throw new PqAccountRefusal('bad_request', 400);
    if (typeof req.expiresAt !== 'number' || !Number.isSafeInteger(req.expiresAt)) throw new PqAccountRefusal('bad_request', 400);
    const now = this.now();
    if (req.expiresAt <= now || req.expiresAt > now + MAX_BIND_TTL_SEC) throw new PqAccountRefusal('binding_expired', 400);
    let cfg: PqConfigV2;
    try {
      cfg = decodeConfigV2(req.config as Hex);
    } catch {
      throw new PqAccountRefusal('bad_request', 400);
    }
    const refusal = checkNewUserConfig(cfg);
    if (refusal) throw new PqAccountRefusal(refusal, 422);

    const userSalt = req.userSalt.toLowerCase() as Hex;
    const account = predictPqAccount(factory, implementation, cfg, userSalt);
    const configHash = localConfigHash(cfg);

    const mine = await this.deps.store.get(sub);
    if (mine && mine.account.toLowerCase() !== account.toLowerCase()) throw new PqAccountRefusal('already_bound_to_another_account', 409);
    const theirs = await this.deps.store.getByAccount(account);
    if (theirs && theirs.sub !== sub) throw new PqAccountRefusal('account_bound_to_another_identity', 409);

    const hash = bindingHash(sub, account, chainId, configHash, BigInt(req.expiresAt));
    const deployed = !/^0x0*$/.test(await this.deps.chain.getCode(account));
    const ok = deployed
      ? await this.deps.chain.isValidSignature(account, hash, req.signature as Hex)
      : await verifyCounterfactual1271(account, chainId, cfg, hash, req.signature as Hex);
    if (!ok) throw new PqAccountRefusal('signature_invalid', 401);

    const row = await this.deps.store.putIfAbsent({
      sub,
      account,
      configHash,
      chainId,
      factory,
      userSalt,
      config: req.config.toLowerCase() as Hex,
      createdAt: now,
    });
    if (row.sub !== sub) throw new PqAccountRefusal('account_bound_to_another_identity', 409);
    if (row.account.toLowerCase() !== account.toLowerCase()) throw new PqAccountRefusal('already_bound_to_another_account', 409);
    await this.deps.bindWallet(sub, account);
    return this.view(row, deployed);
  }
}
