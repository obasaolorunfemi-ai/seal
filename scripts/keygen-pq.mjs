// Makes the post quantum keys and adds their public halves to keys.json.
//   node scripts/keygen-pq.mjs            makes pq1 (ML-DSA-65, co-signs seals and checkpoints) and slh1 (SLH-DSA, checkpoint backup)
// Private keys go to .secrets/PQ_PRIVATE_KEY and .secrets/SLH_PRIVATE_KEY (never committed). Put them in the Worker with
//   npx wrangler secret put PQ_PRIVATE_KEY < .secrets/PQ_PRIVATE_KEY
// then turn signing on with the variables PQ_SIGN=1 (seals and checkpoints) and, if you can afford 40 ms of CPU a day, SLH_SIGN=1.
import { mkdirSync, writeFileSync, readFileSync, existsSync } from 'node:fs';
import { generate, publicJwk, ALG_ML, ALG_SLH } from '../lib/pq.js';

const doc = JSON.parse(readFileSync('keys.json', 'utf8'));
mkdirSync('.secrets', { recursive: true });
for (const [kid, alg, purpose, secretName] of [['pq1', ALG_ML, 'seal-pq', 'PQ_PRIVATE_KEY'], ['slh1', ALG_SLH, 'log-pq-backup', 'SLH_PRIVATE_KEY']]) {
  if (doc.keys.some((k) => k.kid === kid)) { console.log(`${kid} already in keys.json, skipped.`); continue; }
  const g = generate(alg);
  writeFileSync('.secrets/' + secretName, g.secret, { mode: 0o600 });
  doc.keys.push({ kid, alg, purpose, jwk: publicJwk(alg, g.pub) });
  console.log(`Made ${kid} (${alg}). Private key in .secrets/${secretName}.`);
}
// (PQ_PRIVATE_KEY is the 32 byte seed of the ML-DSA key, 43 characters, small enough for a Cloudflare secret.)
// Policy: when set, a seal signed only by the classical algorithm must have been logged and anchored before this moment.
if (!doc.policy) doc.policy = { classicalTrustedUntil: null };
writeFileSync('keys.json', JSON.stringify(doc, null, 2) + '\n');
