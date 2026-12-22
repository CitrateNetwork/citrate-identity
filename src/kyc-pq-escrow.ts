/**
 * L9-WP17 (owner PQ rule): a post-quantum escrow copy of every KYC case DEK.
 *
 * Today each case DEK is wrapped only by `KYC_MASTER_KEY` (AES-256-GCM, `kyc-crypto.ts`). That
 * is quantum-resistant for confidentiality, but there is no recovery path that does not depend on
 * that one symmetric key, and nothing public-key based protects the DEKs. With this module on,
 * each new case's DEK is ALSO sealed to an offline recovery key held by the owner:
 *
 *   pq_wrapped_dek = CPE-1 (X-Wing = ML-KEM-768 + X25519, HKDF-SHA-256, AES-256-GCM)
 *                    sealed to KYC_PQ_RECOVERY_PUBKEY, domain CITRKYC\0 /
 *                    "citrate.identity.kyc-dek.v1", AAD = "kyc-case:" + case id
 *
 * The server holds only the PUBLIC key, so it can seal but never open these copies; only the
 * owner's offline seed opens them (`openWithRecoverySeed`, used by recovery tooling). The AAD
 * binds a copy to its case: moved to another case it does not open.
 *
 * Flag: `KYC_PQ_ESCROW=1` turns it on and then REQUIRES `KYC_PQ_RECOVERY_PUBKEY` (base64 of the
 * 1216-byte X-Wing public key); a missing or malformed key refuses to boot (fail closed). Off by
 * default until the owner's key ceremony mints that key. Implementation:
 * `@citratenetwork/pqc-envelope` (the TypeScript twin of citrate-pqc, same wire format, tested
 * against the Rust goldens). Needs Node 24.7+ (ML-KEM in node:crypto).
 */
import { createHash } from 'node:crypto';

import { envelope, xwing } from '@citratenetwork/pqc-envelope';

import type { PgLike } from './kyc-cases-pg.js';

export const PQ_ESCROW_FLAG = 'KYC_PQ_ESCROW';
export const PQ_RECOVERY_PUBKEY_ENV = 'KYC_PQ_RECOVERY_PUBKEY';
const PUBLIC_KEY_LEN = 1216;

const DOMAIN = {
  magic: Buffer.from('CITRKYC\0', 'latin1'),
  hkdfInfo: Buffer.from('citrate.identity.kyc-dek.v1'),
};

function aad(caseId: string): Buffer {
  return Buffer.from(`kyc-case:${caseId}`);
}

/** SHA-256 (hex) of the recovery public key: which key a copy was sealed to, never the key. */
export function recipientFingerprint(pk: Uint8Array): string {
  return createHash('sha256').update('citrate.identity.kyc-recovery-pk.v1').update(pk).digest('hex');
}

/** Where the escrow copies live. */
export interface PqEscrowStore {
  put(caseId: string, sealedB64: string, recipientFp: string, now: number): Promise<void>;
  get(caseId: string): Promise<{ sealedB64: string; recipientFp: string } | undefined>;
}

const ESCROW_EXISTS_SQL = `SELECT 1 FROM information_schema.tables WHERE table_name = 'kyc_pq_escrow' LIMIT 1`;
const CREATE_ESCROW_SQL = `
CREATE TABLE IF NOT EXISTS kyc_pq_escrow (
  case_id        text   PRIMARY KEY,
  pq_wrapped_dek text   NOT NULL,
  recipient_fp   text   NOT NULL,
  created_at     bigint NOT NULL
)`;

/** Postgres store, beside `kyc_cases` (same pool). */
export class PgPqEscrowStore implements PqEscrowStore {
  constructor(private readonly pool: PgLike) {}

  async ensureSchema(): Promise<void> {
    if ((await this.pool.query(ESCROW_EXISTS_SQL)).rows.length === 0) {
      await this.pool.query(CREATE_ESCROW_SQL);
    }
  }

  async put(caseId: string, sealedB64: string, recipientFp: string, now: number): Promise<void> {
    await this.pool.query(
      `INSERT INTO kyc_pq_escrow (case_id, pq_wrapped_dek, recipient_fp, created_at) VALUES ($1,$2,$3,$4)`,
      [caseId, sealedB64, recipientFp, now],
    );
  }

  async get(caseId: string): Promise<{ sealedB64: string; recipientFp: string } | undefined> {
    const r = await this.pool.query(
      `SELECT pq_wrapped_dek, recipient_fp FROM kyc_pq_escrow WHERE case_id = $1`,
      [caseId],
    );
    const row = r.rows[0] as { pq_wrapped_dek: string; recipient_fp: string } | undefined;
    return row ? { sealedB64: String(row.pq_wrapped_dek), recipientFp: String(row.recipient_fp) } : undefined;
  }
}

/** Seals each new case DEK to the owner's offline recovery key. */
export class KycPqEscrow {
  private readonly fp: string;

  constructor(
    private readonly recoveryPublicKey: Buffer,
    private readonly store: PqEscrowStore,
  ) {
    if (recoveryPublicKey.length !== PUBLIC_KEY_LEN) {
      throw new Error(`${PQ_RECOVERY_PUBKEY_ENV} must be a ${PUBLIC_KEY_LEN}-byte X-Wing public key`);
    }
    this.fp = recipientFingerprint(recoveryPublicKey);
  }

  /** Escrow `dek` for `caseId`. Throws (fail closed) when sealing or the write fails. */
  async put(caseId: string, dek: Buffer, now = Date.now()): Promise<void> {
    const sealed = envelope.seal(this.recoveryPublicKey, DOMAIN, aad(caseId), dek);
    await this.store.put(caseId, sealed.toString('base64'), this.fp, now);
  }

  /**
   * Escrow `dek` for `caseId` unless a copy is already there (an in-flight case made before
   * escrow was on, or one whose first escrow write failed). Idempotent.
   */
  async ensure(caseId: string, dek: Buffer, now = Date.now()): Promise<void> {
    if (await this.store.get(caseId)) return;
    await this.put(caseId, dek, now);
  }

  /**
   * Recovery tooling (offline, never in the server): open a case's escrow copy with the owner's
   * 32-byte X-Wing seed. Throws on a wrong seed, another case, or a changed byte.
   */
  static openWithRecoverySeed(seed: Uint8Array, caseId: string, sealedB64: string): Buffer {
    return envelope.open(seed, DOMAIN, aad(caseId), Buffer.from(sealedB64, 'base64'));
  }

  /**
   * The escrow configured by the environment, or `undefined` when the flag is off. The flag on
   * with no valid key refuses to boot.
   */
  static fromEnv(env: NodeJS.ProcessEnv, store: PqEscrowStore): KycPqEscrow | undefined {
    if (env[PQ_ESCROW_FLAG]?.trim() !== '1') return undefined;
    const raw = env[PQ_RECOVERY_PUBKEY_ENV]?.trim();
    if (!raw) {
      throw new Error(`${PQ_ESCROW_FLAG}=1 requires ${PQ_RECOVERY_PUBKEY_ENV} (the owner's X-Wing recovery public key, base64)`);
    }
    const pk = Buffer.from(raw, 'base64');
    // Parse it the way sealing will (FIPS 203 encapsulation-key check), so a bad key fails at boot.
    envelope.seal(pk, DOMAIN, Buffer.from('boot-check'), Buffer.alloc(32));
    return new KycPqEscrow(pk, store);
  }
}

/** Re-exported for the recovery tool and tests: a fresh recovery keypair (seed stays offline). */
export const generateRecoveryKeypair = (): { seed: Buffer; publicKey: Buffer } => xwing.generate();
