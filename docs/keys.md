# Keys

| Key | Signs | Where the private half lives | Public half |
|---|---|---|---|
| `k1` (purpose `seal`) | seals, credentials, revocation lists | Cloudflare Worker secret `SEAL_PRIVATE_KEY`; a copy in `.secrets/` on the machine that made it (not in git) | `keys.json`, `/.well-known/jwks.json`, `/.well-known/did.json` |
| `log1` (purpose `log`) | transparency log checkpoints only | Worker secret `LOG_PRIVATE_KEY` | the same places, and `/log/key` |
| `KEY_<PRODUCT>` | nothing: they only authorise a product to ask for seals | Worker secrets, and the product's own secret store | not public |
| `AUTH_SECRET` | sign in cookies and code hashes | Worker secret | not public |

Separate seal and log keys mean a problem with one does not touch the other. If `LOG_PRIVATE_KEY` is not set,
the log falls back to the active seal key and `/log/key` says so.

## Rotating a seal key

1. `node scripts/keygen.mjs k2` makes the new pair (private half in `.secrets/`, public half added to `keys.json`).
2. `npx wrangler secret put SEAL_PRIVATE_KEY` with the new private key, and set the variable `ACTIVE_KID` to `k2`.
3. Deploy. New seals use `k2`. Keep `k1` in `keys.json` so seals it made still verify.
4. Update the copies of `keys.json` that products vendor (Fieldstone `seal-keys.json`, the library's `keys`) and
   tell witness operators if the log key changed.

## Withdrawing a key (suspected compromise)

Set `notAfter` on the key in `keys.json` to the last moment you trust it (an ISO time), then deploy. Verifiers that
read the keys ignore anything it signed after that moment, and it is dropped from the DID `assertionMethod`. Seals made
before `notAfter` still verify, and each seal's time is inside its signature, so a late seal cannot be dated earlier.
Then rotate as above. Because every seal is in the transparency log, with daily checkpoints anchored outside Extrafemi
and cosigned by witnesses, the moment a key stopped being trustworthy can be argued from public evidence.

## What is not done

- The private keys are Worker secrets. Cloudflare imports them as non extractable keys, but they are not in a hardware
  module, and the person who sets the secret handles the key once. A hardware backed or threshold arrangement (a key
  split between several people, or held in a cloud key management service that supports Ed25519) is worth evaluating
  before large scale use.
- `AUTH_SECRET_PREV` lets sign in cookies survive a secret rotation, but codes in flight (10 minutes) do not.
