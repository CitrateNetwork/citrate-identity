/**
 * Whether two subjects are known to be the same member, for the rule that nobody decides their
 * own KYC case (admin-kyc-actions.ts) and that an operator never binds their own case
 * (kyc-person-backfill.ts).
 *
 * A member can hold more than one subject: an account id, and a wallet address that signs in
 * on its own. The identity service records these links in two places, and both are read here:
 *   - the wallet registry (`identity-registry.ts`): the wallets an account has proven, and the
 *     account a wallet belongs to;
 *   - the user store (`auth/stores.ts`): the account's bound wallet.
 * Two subjects are the same member when they are equal (ignoring case and surrounding space),
 * or when the sets of subjects and wallets reachable from each of them overlap.
 *
 * WHAT THIS CANNOT KNOW: two accounts of one person that share no recorded link (two separate
 * sign-ups with no common wallet) look like two people. No code here or elsewhere in this
 * service can tell them apart. The own-case rule is therefore complete only when the admins are
 * different people, which is an operating requirement, not something this module enforces.
 *
 * Fail closed: when a link source cannot be read, the answer is `unknown` and the caller
 * refuses. Nothing here logs; subjects and addresses never leave the function.
 */

export interface SubjectLinkage {
  /** The wallets an account has linked (wallet registry `list`). */
  walletsOf(sub: string): Promise<string[]>;
  /** The account a wallet is linked to, or null (wallet registry `ownerOf`). */
  ownerOf(address: string): Promise<string | null>;
  /** The account's bound wallet, or undefined (user store). Optional: not every deployment has one. */
  boundWalletOf?(sub: string): Promise<string | undefined>;
}

const norm = (s: string): string => s.trim().toLowerCase();
const looksLikeAddress = (s: string): boolean => /^0x[0-9a-f]{40}$/.test(s);

/** Two principals are the same subject string (an address subject differs only by case). */
export function sameSubject(a: string, b: string): boolean {
  return norm(a) === norm(b);
}

/**
 * Everything recorded as belonging to the member behind `sub`: the subject itself, its linked
 * and bound wallets, and (for a wallet subject) the account that wallet belongs to with that
 * account's wallets. One hop each way is the whole graph: a wallet links to at most one account.
 * Throws when a source cannot be read.
 */
async function reachable(sub: string, linkage: SubjectLinkage): Promise<Set<string>> {
  const out = new Set<string>();
  const addAccount = async (account: string) => {
    const a = norm(account);
    if (out.has(`acct:${a}`)) return;
    out.add(`acct:${a}`);
    out.add(a);
    for (const w of await linkage.walletsOf(account)) out.add(norm(w));
    const bound = linkage.boundWalletOf ? await linkage.boundWalletOf(account) : undefined;
    if (bound) out.add(norm(bound));
  };
  await addAccount(sub);
  // Every wallet found so far (and the subject itself, when it is a wallet) leads to its owner.
  for (const v of [...out]) {
    if (!looksLikeAddress(v)) continue;
    const owner = await linkage.ownerOf(v);
    if (owner) await addAccount(owner);
  }
  const plain = new Set<string>();
  for (const v of out) if (!v.startsWith('acct:')) plain.add(v);
  return plain;
}

export type SameMember = 'same' | 'different' | 'unknown';

/**
 * `same` when the two subjects are equal or share a recorded link; `different` when every
 * source was read and none links them; `unknown` when a source could not be read (the caller
 * refuses). Without a linkage only equality can be decided.
 */
export async function sameMember(a: string, b: string, linkage: SubjectLinkage | undefined): Promise<SameMember> {
  if (sameSubject(a, b)) return 'same';
  if (!linkage) return 'different';
  try {
    const ra = await reachable(a, linkage);
    const rb = await reachable(b, linkage);
    for (const v of ra) if (rb.has(v)) return 'same';
    return 'different';
  } catch {
    return 'unknown';
  }
}

/**
 * The linkage over the service's wallet registry and user store. A user-store lookup that
 * throws for a subject it cannot hold (a wallet subject is not an account row) counts as "no
 * bound wallet"; a wallet-registry failure propagates, so the answer is `unknown`.
 */
export function subjectLinkageOf(deps: {
  registry: { list(sub: string): Promise<{ address: string }[]>; ownerOf(address: string): Promise<string | null> };
  users?: { findById(id: string): Promise<{ primaryWallet?: string } | undefined> };
}): SubjectLinkage {
  const users = deps.users;
  return {
    walletsOf: async (sub) => (await deps.registry.list(sub)).map((w) => w.address),
    ownerOf: (address) => deps.registry.ownerOf(address),
    ...(users
      ? {
          boundWalletOf: async (sub: string) => {
            try {
              return (await users.findById(sub))?.primaryWallet;
            } catch {
              return undefined;
            }
          },
        }
      : {}),
  };
}
