# Seal

An open registry: anyone with an email account can seal a file (its SHA 256 fingerprint is made in their browser, the file never arrives), and anyone can check one. Products seal their own documents too.

Two kinds of seal share one registry:

- **File seals** (anyone, `v: 2`): the seal covers the file's own bytes. For a PDF it is added as an incremental update after the last page, like an Adobe signature's byte range, so any change to the original shows. A file passes as genuine only if it ends exactly as the seal left it: anything added afterwards (a signature, a note, a new page) makes the verdict `added`, because an appended update can change what a page shows. Other file types are checked by fingerprint against the registry (`GET /v1/by-hash`).
- **Payload seals** (products, `v: 1`): the seal covers hidden text a product puts in its PDF.

Signing in is by emailed code. Seals show a partly hidden email, plus any domain the sealer proved with a DNS TXT record at `_extrafemi-seal.<domain>`. 20 free seals a day per account (`USER_DAILY_LIMIT`).

A signed seal hidden inside a document, a Worker that issues the seals, and a page that scans them.
Used by Fieldstone, Whetstone, Inkstone, SignSecure and TouchStone.

A seal says: this product issued document `id`, for content with SHA 256 hash `h`, at time `t`,
signed with Extrafemi key `kid`. It sits in the PDF's Info dictionary, in its XMP metadata (Acrobat
shows it under Additional Metadata) and in a hidden stream holding the exact text the hash covers.
Nothing is drawn on a page.

## Parts

| Path | What |
|---|---|
| `lib/seal.js` | The library: `embed`, `read`, `scan`, `signSeal`, `sha256Hex`. No dependencies; pdf-lib is passed in. |
| `src/worker.mjs` | The Worker: `POST /v1/sign`, `POST /v1/revoke`, `GET /v1/lookup`, `GET /.well-known/seal-keys.json`, and the scan page. |
| `public/index.html` | The scan page (drop a PDF). |
| `packages/seal` | The npm package `@extrafemi-ai/seal`, built from `lib/` by `npm run package`. Not published until a `v*` tag is pushed (see `.github/workflows/release.yml`). |
| `python/` | Python library `extrafemi-seal` (checks file seals, sidecars, batch receipts, Merkle proofs, log notes). `python3 -m unittest discover python/tests` |
| `go/` | Go library, standard library only. `cd go && go test ./...` |
| `vectors/vectors.json` | Test vectors made by the JavaScript library (`node scripts/make-vectors.mjs`); the Python and Go tests read them. |
| `keys.json` | Public keys. Safe to share; published by the Worker. |
| `scripts/keygen.mjs` | Makes a key pair. The private key goes to `.secrets/` (git ignored) and into the `SEAL_PRIVATE_KEY` secret. |

## Setup (once)

```
npx wrangler d1 create seal          # put the id in wrangler.jsonc
npm run keygen -- k1                 # already done for k1; the private key is in .secrets/
npx wrangler secret put SEAL_PRIVATE_KEY < .secrets/SEAL_PRIVATE_KEY
npx wrangler secret put AUTH_SECRET        # 32+ random characters, signs the sign in cookie
npx wrangler secret put RESEND_API_KEY     # sends the sign in code
npx wrangler secret put MAIL_FROM          # a sender on a domain verified at Resend
npx wrangler secret put KEY_FIELDSTONE   # long random strings, one per product
npx wrangler secret put KEY_WHETSTONE
npx wrangler secret put KEY_INKSTONE
npx wrangler secret put KEY_SIGNSECURE
npm run deploy
```

## Adding a seal to a product

1. Decide the **sealed content**: the exact text or canonical data the document is drawn from, and
   give the document a unique id.
2. Your server computes `h = sha256(content)` itself (never trust a hash from a browser), then
   `POST /v1/sign` with `Authorization: Bearer <your product key>` and `{ id, h }`. Ask again with the
   same id and content and you get the same seal; the same id with other content is refused.
3. Make the PDF, then `embed(pdfBytes, { seal, payload: content }, PDFLib)`.
4. Remove any printed hash from the pages. The seal is the proof.
5. Scanning is `scan(pdfBytes, { PDFLib, keys, lookup })`; the page at the Worker's root does it.

What a genuine result means, and does not: the sealed content and seal are exactly as issued. It
does not prove the words drawn on the pages still match the sealed content, so draw the pages from the
same data you seal.

## Tests

```
npm test                              # the library, offline
node test/file.test.mjs               # file seals on four PDF makers
npm run dev                           # then, in another shell:
node test/worker.test.mjs http://localhost:8787      # product sealing
node test/accounts.test.mjs http://localhost:8787    # accounts, seals, domains (needs MAIL_MOCK=1, USER_DAILY_LIMIT=5 in .dev.vars)
node test/passkey.test.mjs http://localhost:8787     # passkeys with a software authenticator (needs RP_ORIGIN=http://localhost:8787)
node test/abuse.test.mjs http://localhost:8787       # reports, operator takedown, the keys document seal (needs ADMIN_KEY in .dev.vars)
# the local limits are real: between runs, npx wrangler d1 execute seal --local --command "DELETE FROM rate; DELETE FROM usage;"
```

## Standards

Built on JWS (RFC 7515), JCS (RFC 8785), JWKS, did:web, W3C Verifiable Credentials, a Merkle transparency log
(RFC 9162) with C2SP signed checkpoints, RFC 3161 time stamps and OpenTimestamps anchoring. See
`docs/standards.md` for what is done and what is left, and `/spec` on the site for the format.

## Command line

```
node bin/seal.mjs verify file.pdf          # check the seal inside a PDF
node bin/seal.mjs check any-file           # is this exact file in the registry?
node bin/seal.mjs hash any-file            # SHA 256 fingerprint
node bin/seal.mjs jws <token>              # check a seal, credential or revocation list
```

## Document time stamps and witnesses

`addDocTimeStamp` adds a PAdES document time stamp (RFC 3161) to a PDF; `POST /v1/timestamp` relays the
request to a public authority. `witness/` is a transparency log witness anyone can run, and the log asks
the witnesses in `WITNESSES` to cosign each daily checkpoint. `node bin/seal.mjs checkpoint` checks it all.
