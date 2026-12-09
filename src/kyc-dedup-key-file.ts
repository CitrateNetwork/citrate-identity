/**
 * The KYC dedup key from a FILE, and the one-person gate built from it.
 *
 * Lead decision 2026-12-09T12:39:58Z (overnight authority, owner round 7): for the soak the
 * dedup HMAC key (256 bits, generated at the soak key sitting) lives on the identity host as a
 * key file with mode 0400, owned by the service user: the same custody pattern as the paymaster
 * sponsor seed (CUT-247). `KYC_DEDUP_KEY_REF=file:///etc/citrate-identity/kyc-dedup.key`.
 *
 * Fail closed: a missing file, a file anyone else can read, a writable file, a file not owned by
 * the service user, or anything but exactly 32 bytes (raw, or 64 hex characters) refuses. The
 * key is never logged and never put in an error message. op:// and kms:// references still
 * parse (kyc-dedup.ts) but have no resolver backend here, so they refuse too.
 */
import { readFile, stat } from 'node:fs/promises';
import { isAbsolute } from 'node:path';

import { DedupGate, DedupIndex, DedupKeyError, resolveDedupKeySource, type SecretResolver } from './kyc-dedup.js';
import type { PgLike } from './kyc-cases-pg.js';

const KEY_LEN = 32;
const HEX_RE = /^(0x)?[0-9a-fA-F]{64}$/;

export class FileSecretResolver implements SecretResolver {
  async resolve(ref: string): Promise<Buffer> {
    if (!ref.startsWith('file://')) throw new DedupKeyError('this resolver reads file:/// references only');
    const path = ref.slice('file://'.length);
    if (!isAbsolute(path)) throw new DedupKeyError('the dedup key file path must be absolute (file:///...)');
    let st;
    try {
      st = await stat(path);
    } catch {
      throw new DedupKeyError('the dedup key file is missing or unreadable');
    }
    if (!st.isFile()) throw new DedupKeyError('the dedup key reference is not a regular file');
    if ((st.mode & 0o777) !== 0o400) throw new DedupKeyError('the dedup key file must be mode 0400');
    if (typeof process.getuid === 'function' && st.uid !== process.getuid()) {
      throw new DedupKeyError('the dedup key file is not owned by the service user');
    }
    const raw = await readFile(path);
    try {
      const text = raw.toString('utf8').trim();
      const key = HEX_RE.test(text) ? Buffer.from(text.replace(/^0x/, ''), 'hex') : Buffer.from(raw);
      if (key.length !== KEY_LEN) {
        key.fill(0);
        throw new DedupKeyError(`the dedup key file must hold exactly ${KEY_LEN} bytes (raw or 64 hex characters)`);
      }
      return key;
    } finally {
      raw.fill(0);
    }
  }
}

/**
 * The one-person gate for the verification engine, or undefined when KYC_DEDUP_KEY_REF is unset
 * (today's behaviour). Throws DedupKeyError when the reference is set but unusable, after
 * reading the key once, so a bad key file stops the gate at startup instead of at the first case.
 */
export async function dedupGateFromEnv(env: NodeJS.ProcessEnv, deps: { pool: PgLike }): Promise<DedupGate | undefined> {
  if (env.KYC_DEDUP_KEY_REF === undefined && env.KYC_DEDUP_KEY === undefined) return undefined;
  const keySource = resolveDedupKeySource(env, { resolver: new FileSecretResolver() });
  const probe = await keySource.getKey();
  probe.fill(0);
  const index = new DedupIndex(deps.pool);
  await index.ensureSchema();
  return new DedupGate({ index, keySource });
}

let cached: Promise<DedupGate | undefined> | undefined;

/** The process-wide gate over DATABASE_URL (built once). Rejects when the key file is unusable. */
export function getDedupGate(env: NodeJS.ProcessEnv = process.env): Promise<DedupGate | undefined> {
  cached ??= (async () => {
    if (env.KYC_DEDUP_KEY_REF === undefined && env.KYC_DEDUP_KEY === undefined) return undefined;
    const db = env.DATABASE_URL?.trim();
    if (!db) throw new DedupKeyError('KYC_DEDUP_KEY_REF is set but DATABASE_URL is not (the dedup index lives there)');
    const { Pool } = await import('pg');
    return dedupGateFromEnv(env, { pool: new Pool({ connectionString: db }) });
  })().catch((e: unknown) => {
    cached = undefined; // retry on the next case (the operator may fix the file)
    throw e;
  });
  return cached;
}
