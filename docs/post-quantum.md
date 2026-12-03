# Post quantum plan

Why: in December 2026 a Cloudflare executive told people to assume systems using RSA or elliptic curves are in scope of a serious,
undisclosed briefing. No break has been shown publicly, and resource estimates for a quantum computer are still paper estimates.
Seal signs with Ed25519 (elliptic curve), so it prepares anyway.

## What is built

| Measure | Where | Switch |
|---|---|---|
| ML-DSA-65 co-signature on every seal (a second compact JWS over the same payload) | `lib/pq.js`, `src/seals.mjs`, `seal.pq` | `PQ_SIGN=1` and secret `PQ_PRIVATE_KEY` |
| ML-DSA-65 signature line on each daily checkpoint | `src/log.mjs`, `/log/daily/<day>` (`cosignedNote`, `pqSignatures`) | same |
| SLH-DSA-SHA2-128f signature line on each daily checkpoint (hash based backup) | same | `SLH_SIGN=1` and secret `SLH_PRIVATE_KEY` |
| Break date rule: after `policy.classicalTrustedUntil`, a classical only seal needs Bitcoin anchored evidence from before it | `lib/seal.js` `finish`, record field `anchored` | set the date in `keys.json` and deploy |
| A time stamp authority that does not use RSA (Sigstore, ECDSA only) | `src/log.mjs` | always on |
| RS256 (RSA) removed from passkeys | `src/passkeys.mjs` | always |

Keys: `node scripts/keygen-pq.mjs` makes `pq1` and `slh1`. `PQ_PRIVATE_KEY` is the 32 byte seed of the ML-DSA key (43 characters), because the full 4032 byte key is too big for a Cloudflare secret (limit 5.1 kB); the Worker rebuilds the key from the seed once per isolate (about a millisecond).
It writes the private halves to `.secrets/` and the public halves into
`keys.json`. Put them in the Worker with `npx wrangler secret put PQ_PRIVATE_KEY < .secrets/PQ_PRIVATE_KEY` (and `SLH_PRIVATE_KEY`).

## Cost (measured on a laptop, Node)

ML-DSA-65 sign 4.5 ms, verify 1.5 ms. SLH-DSA-SHA2-128f sign 40 ms, verify 3 ms. A seal's co-signature adds about 3.3 KB; the
public key is 1.9 KB. The Cloudflare free plan allows about 10 ms of CPU per request, which sealing already approaches, so
**ML-DSA per seal may exceed the free plan and SLH-DSA once a day almost certainly does**. Both are off until you set the switches.
Measure on the real Worker before turning them on (Workers Paid, about 5 dollars a month, has no such limit in practice).

## Declaring a break

1. Decide the last moment you trust the classical algorithms and set `"policy": { "classicalTrustedUntil": "<ISO time>" }` in `keys.json`.
2. Deploy. The keys document changes, so it is sealed again in the log (a dated public event).
3. Libraries and the page now show `classical-only` for any seal that has no valid post quantum signature and no Bitcoin
   anchored evidence from before that moment. Seals made after the break with a valid `pq` signature stay trusted.
4. Rotate the seal and log keys to new ones, and sign new seals with the post quantum key at least.

How the rule works: a daily checkpoint contains the Merkle root of everything logged so far, and that root is committed to
Bitcoin. A forger with a broken signature algorithm can make a new seal, but cannot put an entry into a checkpoint that was
anchored earlier, so the seal's place in time cannot be backdated. The registry reports each entry's first covering checkpoint
and whether Bitcoin confirmed it (`anchored` in the lookup answer). The bound it gives is the end of the day after the checkpoint.

## What is not done

- The Python and Go libraries ignore `pq` and do not apply the break date rule yet (the vectors and tests would need ML-DSA there).
- No tool checks the post quantum signature on a checkpoint on the command line yet (`lib/pq.js` `verifyPqNote` does it in code).
- The JOSE and C2SP identifiers for ML-DSA and SLH-DSA are drafts; names here may change.
- TLS, DKIM, passkey (ES256) and the Ed25519 signatures themselves are not post quantum. The co-signature and the anchored log are
  what carry trust if they fall. Cloudflare's own TLS is Cloudflare's to migrate.
- Sigstore's TSA is ECDSA, so it is not post quantum either. Only Bitcoin anchoring is hash based.
- A seal with a valid co-signature is accepted after a break even without a log anchor; this assumes ML-DSA holds.
