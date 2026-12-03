// Makes an Ed25519 key pair for signing seals.
//   node scripts/keygen.mjs k1
// Writes the private key to .secrets/SEAL_PRIVATE_KEY (never committed; put it in Cloudflare with
// `npx wrangler secret put SEAL_PRIVATE_KEY < .secrets/SEAL_PRIVATE_KEY`) and the public key into
// keys.json, which is published at /.well-known/seal-keys.json and is safe to share and commit.
import { mkdirSync, writeFileSync, readFileSync, existsSync } from 'node:fs';
import { b64u } from '../lib/seal.js';

const kid = process.argv[2] || 'k1';
const pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
const priv = b64u(new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey)));
const jwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
mkdirSync('.secrets', { recursive: true });
writeFileSync('.secrets/SEAL_PRIVATE_KEY', priv, { mode: 0o600 });
const file = 'keys.json';
const keys = existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : { keys: [] };
if (keys.keys.some((k) => k.kid === kid)) { console.error(`keys.json already has ${kid}. Use a new id, such as k2.`); process.exit(1); }
keys.keys.push({ kid, alg: 'Ed25519', jwk: { kty: jwk.kty, crv: jwk.crv, x: jwk.x } });
writeFileSync(file, JSON.stringify(keys, null, 2) + '\n');
console.log(`Made ${kid}. Private key in .secrets/SEAL_PRIVATE_KEY, public key added to keys.json.`);
