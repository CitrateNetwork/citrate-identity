/**
 * Ops entrypoint for signing-key rotation (FUA-IDENTITY-06 / KEYSAFE K2, AUTH-HARDEN).
 *
 *   npm run rotate-key
 *
 * Rotates BOTH signers together: a fresh RS256 (RSA-3072) key and a fresh ML-DSA-65 key
 * become the active signers, and each previous signer stays published as a verify-only
 * retiring key so outstanding tokens keep verifying for the overlap window. Run it again (at
 * least one ID-token TTL later) to fully retire the old pair. See docs/KEY_MANAGEMENT.md and
 * docs/DUAL_SIGNED_TOKENS.md.
 *
 * Prints ONLY key ids, never key material.
 */
import { rotateJwks } from '../src/config.js';
import { rotatePqJwks } from '../src/dual-jws.js';

const jwks = await rotateJwks();
const pq = rotatePqJwks();
console.log('[rotate-jwks] rotation complete. published kids (keys[0] signs):');
for (const [label, set] of [
  ['RS256', jwks.keys],
  ['ML-DSA-65', pq.keys],
] as const) {
  for (const [i, k] of set.entries()) {
    console.log(`  ${label} [${i}] ${k.kid}${i === 0 ? '  <- active signer' : '  <- retiring (verify-only)'}`);
  }
}
console.log('[rotate-jwks] restart the authority to pick up the new signers.');
