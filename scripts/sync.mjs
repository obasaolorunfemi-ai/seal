// Copies the library next to the scan page so the page and the products can load it.
import { copyFileSync } from 'node:fs';
for (const f of ['seal.js', 'merkle.js', 'batch.js', 'stamp.js', 'qrcode.mjs']) copyFileSync('lib/' + f, 'public/' + f);
// the post quantum module, bundled with its one dependency so the page and the package need nothing installed
import { buildSync } from 'esbuild';
buildSync({ entryPoints: ['lib/pq.js'], bundle: true, format: 'esm', minify: true, target: 'es2022', outfile: 'public/pq.js', legalComments: 'none' });
console.log('public/ library files updated');
