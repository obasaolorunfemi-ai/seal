// Builds packages/seal from lib/ so the npm package never drifts from the Worker's copy. Run: npm run package
import { execFileSync } from 'node:child_process';
import { cpSync, mkdirSync, rmSync, copyFileSync, writeFileSync, readFileSync } from 'node:fs';
execFileSync('node', ['scripts/embed-keys.mjs'], { stdio: 'inherit' });
const out = 'packages/seal';
rmSync(`${out}/lib`, { recursive: true, force: true });
rmSync(`${out}/bin`, { recursive: true, force: true });
mkdirSync(`${out}/lib`, { recursive: true });
mkdirSync(`${out}/bin`, { recursive: true });
for (const f of ['seal.js', 'merkle.js', 'batch.js', 'note.js', 'cosign.js', 'tsr.js', 'ots.js', 'stamp.js', 'qrcode.mjs', 'keys.js']) cpSync(`lib/${f}`, `${out}/lib/${f}`);
// the post quantum module is bundled with its dependency, so the package still has no dependencies
import { buildSync } from 'esbuild';
buildSync({ entryPoints: ['lib/pq.js'], bundle: true, format: 'esm', minify: true, target: 'es2022', outfile: `${out}/lib/pq.js`, legalComments: 'none' });
// The CLI imports ../lib/..., which is the same relative layout inside the package.
copyFileSync('bin/seal.mjs', `${out}/bin/seal.mjs`);
copyFileSync('LICENSE', `${out}/LICENSE`);
const v = JSON.parse(readFileSync('package.json', 'utf8')).version;
const p = JSON.parse(readFileSync(`${out}/package.json`, 'utf8'));
p.version = v;
writeFileSync(`${out}/package.json`, JSON.stringify(p, null, 2) + '\n');
console.log(`packages/seal ready, version ${v}`);
