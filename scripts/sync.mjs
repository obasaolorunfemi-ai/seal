// Copies the library next to the scan page so the page and the products can load it.
import { copyFileSync } from 'node:fs';
for (const f of ['seal.js', 'merkle.js', 'batch.js', 'stamp.js', 'qrcode.mjs']) copyFileSync('lib/' + f, 'public/' + f);
console.log('public/ library files updated');
