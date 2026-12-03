# @extrafemi-ai/seal

Seal and check files with [Extrafemi Seal](https://seal.extrafemi.com). No dependencies. Runs in Node 20 or later and in browsers (it only uses Web Crypto).

```bash
npm install @extrafemi-ai/seal
npx seal verify contract.pdf          # command line check against the live registry
```

```js
import { scan, scanSidecar, sha256Hex } from '@extrafemi-ai/seal';

const keys = (await (await fetch('https://seal.extrafemi.com/.well-known/seal-keys.json')).json()).keys;
const lookup = async (p, id) => (await fetch(`https://seal.extrafemi.com/v1/lookup?p=${p}&id=${id}`)).json();

const r = await scan(new Uint8Array(fileBytes), { keys, lookup });
console.log(r.status, r.message);   // genuine, altered, revoked, unknown-key or no-seal
```

The keys that were current at release are built in, so you can check offline: `import { SEAL_KEYS } from '@extrafemi-ai/seal/keys'` and pass `keys: SEAL_KEYS`. The registry seals its own keys document in the public log, and `KEYS_SHA256` is the hash to look up.

Other entry points: `@extrafemi-ai/seal/batch` (batch receipts), `/merkle` (RFC 9162 proofs), `/note` and `/cosign` (signed log checkpoints and witnesses), `/ots` and `/tsr` (Bitcoin and RFC 3161 time proofs), `/stamp` (visible QR stamp).

Sealing a PDF needs `pdf-lib` 1.17.1 (an optional peer dependency); checking file seals does not.

Also available for [Python](https://github.com/obasaolorunfemi-ai/seal/tree/main/python) and Go. Source, spec and tests: https://github.com/obasaolorunfemi-ai/seal. MIT licence.
