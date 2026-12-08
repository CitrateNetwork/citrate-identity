---
created: 2026-12-08
branch: feat/auth-harden-dual-jws
author: Larry Klosowski
status: active
---

# Dual-signed identity tokens (RS256 RSA-3072 + ML-DSA-65)

Owner decision 2026-12-08 (round 3, item 5): every token auth.citrate.ai signs carries a
classical RSA-3072 signature for standard OIDC clients AND an ML-DSA-65 signature (FIPS 204)
that Citrate's own apps and services require.

## Format

The canonical token is one JWS in JSON General Serialization (RFC 7515 section 7.2.1):

```json
{
  "payload": "<base64url claims>",
  "signatures": [
    { "protected": "<base64url {\"alg\":\"RS256\",\"kid\":\"citrate-...\",\"typ\":\"JWT\"}>", "signature": "..." },
    { "protected": "<base64url {\"alg\":\"ML-DSA-65\",\"kid\":\"citrate-pq-...\",\"typ\":\"JWT\"}>", "signature": "..." }
  ]
}
```

- `signatures[0]` is RS256 under an RSA key of at least 3072 bits. Its compact form
  `protected.payload.signature` is exactly the ordinary `id_token`, so standard clients see
  nothing new.
- `signatures[1]` is ML-DSA-65, pure mode, empty context, over
  `ASCII(protected || "." || payload)`. Its `typ` equals the RS256 entry's `typ`.
- No unprotected `header` members; no `jwk`, `jku`, `x5u`, `x5c`, `crit`, `b64` or `zip`.

### Transport next to a compact token

The ML-DSA entry travels detached as `<protected>.<signature>`:

| Where | Member |
|---|---|
| `/token` response (code, refresh and device grants) | `citrate_pq_sig` next to `id_token` |
| SIWE direct path (`POST /siwe/verify`, when enabled) | `citrate_pq_sig` next to `id_token` |
| LinkedIn social assertion (loopback redirect) | query `assertion_pq` next to `assertion` |
| Service-to-service forwarding (recommended) | header `X-Citrate-PQ-Sig` next to the bearer token |

`joinDual(compact, detached)` in `@citrate/oidc-client/dual-jws` rebuilds the general JWS.

## Keys and JWKS

| Key | File (mode 0600, volume `identity_keys`) | Published in `/jwks` as |
|---|---|---|
| RS256 RSA-3072 | `.keys/jwks.json` (`JWKS_PATH`) | `{"kty":"RSA","alg":"RS256","use":"sig","kid","n","e"}` |
| ML-DSA-65 | `.keys/jwks-pq.json` (`PQ_JWKS_PATH`) | `{"kty":"AKP","alg":"ML-DSA-65","use":"sig","kid","pub"}` |

**Non-standard.** The `AKP` key type and the `ML-DSA-65` JOSE algorithm follow the IETF
draft `draft-ietf-cose-dilithium` (ML-DSA for JOSE and COSE); they are not in a published RFC
yet. jose-style libraries pick keys by `kty` for the token's `alg`, so they skip the AKP key.
A relying party whose JOSE library rejects an unknown `kty` in the whole set must filter the
set first (Citrate's own Rust and TS verifiers parse keys leniently). Discovery advertises the
scheme under the non-standard member `citrate_dual_jws`.

The authority refuses to boot without ML-DSA-65 in node:crypto (Node 24.7+, OpenSSL 3.5):
there is no classical-only mode.

## Verifying (Citrate apps and services)

```ts
import { joinDual, verifyDualJws } from '@citrate/oidc-client/dual-jws';
const { claims } = verifyDualJws(joinDual(idToken, pqSig), jwksFromIssuer, { typ: 'JWT' });
// then check iss, aud, exp, nonce on `claims` exactly as before
```

Both signatures must verify under keys the JWKS names by `kid`, the RSA key must have at least
3072 bits, and the order is fixed (RS256 then ML-DSA-65). There is no "either" path.

Consumers to move (each its own PR, each REQUIRES the ML-DSA half): citrate-core
(`kit/src/oidc.rs`, `lanes/l6/social_assertion.rs`), citrate-comms webapp, citrate-memories
(webapp + mem-gateway), citrate-explorer, core-membership, citrate-landing (orchard), and the
wallet extension (which today decodes without verifying). The inference gateway reads `/me`
with an opaque access token and needs no change.

## Rotation plan

1. **First deploy of this change.** The authority generates `.keys/jwks-pq.json` on boot and,
   because the active RSA key is 2048 bits, rotates RSA once on load: a fresh RSA-3072 key
   signs, the old 2048-bit key stays published as retiring for the overlap window. Tokens
   issued before the deploy carry no ML-DSA half, so Citrate verifiers refuse them and members
   sign in again within one ID-token TTL (1 hour); external clients are unaffected.
2. **Order of rollout.** Deploy identity first (it only adds), then switch each consumer to
   `verifyDualJws` (each consumer refuses tokens without the PQ half from that moment).
3. **Routine rotation.** `npm run rotate-key` rotates both keys together; restart the
   authority. Wait at least one ID-token TTL, then rotate again to retire the previous pair.
   Rotate at least every 90 days and at once on any suspicion of exposure.
4. **Compromise.** Rotate twice in a row (drops the old pair from `/jwks` immediately) and
   revoke sessions (`/logout` cascade); every outstanding token stops verifying.
5. **Backups.** Both key files live on the `identity_keys` volume. Back them up only through
   the PQ-encrypted backup path (PQ_REST_SIG matrix O-5); never as plaintext.
