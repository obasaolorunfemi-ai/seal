# Extrafemi Seal

A signed seal hidden inside a document, a Worker that issues the seals, and a page that scans them.
Used by Fieldstone, Whetstone, Inkstone and SignSecure.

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
| `keys.json` | Public keys. Safe to share; published by the Worker. |
| `scripts/keygen.mjs` | Makes a key pair. The private key goes to `.secrets/` (git ignored) and into the `SEAL_PRIVATE_KEY` secret. |

## Setup (once)

```
npx wrangler d1 create seal          # put the id in wrangler.jsonc
npm run keygen -- k1                 # already done for k1; the private key is in .secrets/
npx wrangler secret put SEAL_PRIVATE_KEY < .secrets/SEAL_PRIVATE_KEY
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
npm run dev                           # then, in another shell:
node test/worker.test.mjs http://localhost:8787
```
