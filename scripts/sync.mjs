// Copies the library next to the scan page so the page and the products can load it.
import { copyFileSync } from 'node:fs';
copyFileSync('lib/seal.js', 'public/seal.js');
console.log('public/seal.js updated');
