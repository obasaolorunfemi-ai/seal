// Seals each file in a folder with Seal itself, and writes a .seal.json certificate beside it, so anyone can check a
// downloaded release file against the registry and the public log. Skips quietly when no SEAL_API_KEY is set.
//   node scripts/seal-release.mjs dist
import { readdirSync, readFileSync, writeFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { sha256Hex, makeSidecar } from '../lib/seal.js';

const dir = process.argv[2] || 'dist';
const key = process.env.SEAL_API_KEY;
const site = process.env.SEAL_URL || 'https://seal.extrafemi.com';
if (!key) { console.log('No SEAL_API_KEY: release files are not sealed.'); process.exit(0); }

const walk = (d) => readdirSync(d).flatMap((n) => { const p = join(d, n); return statSync(p).isDirectory() ? walk(p) : [p]; });
for (const f of walk(dir).filter((p) => !p.endsWith('.seal.json'))) {
  const bytes = new Uint8Array(readFileSync(f));
  const h = await sha256Hex(bytes);
  const r = await fetch(site + '/v1/seal', { method: 'POST', headers: { Authorization: 'Bearer ' + key, 'Content-Type': 'application/json' }, body: JSON.stringify({ h, title: f.split('/').pop() }) });
  const body = await r.json().catch(() => ({}));
  if (!r.ok || !body.seal) { console.error(`Could not seal ${f}: ${r.status} ${body.error || ''}`); process.exit(1); }
  writeFileSync(f + '.seal.json', JSON.stringify(makeSidecar(body.seal, f.split('/').pop(), bytes.length), null, 2) + '\n');
  console.log(`sealed ${f} as ${body.seal.id}`);
}
