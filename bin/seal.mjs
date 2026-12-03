#!/usr/bin/env node
// Extrafemi Seal command line checker. Needs Node 20 or later.
//   seal verify <file.pdf> [--keys keys.json] [--offline]   check the seal inside a PDF
//   seal check <file>       [--offline]                      is this exact file (any type) in the registry?
//   seal hash <file>                                         print the SHA 256 fingerprint
//   seal jws <token>        [--keys keys.json]               check a seal, credential or revocation list (a JWS)
// By default it reads the public keys and asks the registry at https://seal.extrafemi.com.
// With --keys and --offline it needs no network at all.
import { readFileSync } from 'node:fs';
import { scan, sha256Hex, verifyJws, parseJws } from '../lib/seal.js';

const SITE = process.env.SEAL_URL || 'https://seal.extrafemi.com';
const args = process.argv.slice(2);
const flag = (n) => { const i = args.indexOf(n); if (i < 0) return null; const v = args[i + 1]; args.splice(i, 2); return v; };
const bool = (n) => { const i = args.indexOf(n); if (i < 0) return false; args.splice(i, 1); return true; };
const keysFile = flag('--keys');
const offline = bool('--offline');
const [cmd, target] = args;

const fail = (m) => { console.error(m); process.exit(2); };
async function loadKeys() {
  if (keysFile) return JSON.parse(readFileSync(keysFile, 'utf8')).keys;
  if (offline) fail('--offline needs --keys <file>.');
  return (await (await fetch(SITE + '/.well-known/seal-keys.json')).json()).keys;
}
const lookup = async (p, id) => (offline ? null : (await fetch(`${SITE}/v1/lookup?p=${encodeURIComponent(p)}&id=${encodeURIComponent(id)}`)).json());
const read = (f) => new Uint8Array(readFileSync(f));

if (cmd === 'hash' && target) {
  console.log(await sha256Hex(read(target)));
} else if (cmd === 'verify' && target) {
  let PDFLib = null; try { PDFLib = await import('pdf-lib'); } catch { /* file seals do not need it */ }
  const r = await scan(read(target), { PDFLib, keys: await loadKeys(), lookup });
  console.log(`${r.status.toUpperCase()}: ${r.message}`);
  if (r.seal) console.log(`  sealed by ${r.seal.p === 'user' ? r.seal.by : r.seal.p} at ${r.seal.t}, seal ${r.seal.id}`);
  if (r.checks) console.log(`  signature ${r.checks.signature ? 'valid' : 'NOT valid'}, content ${r.checks.content === null ? 'not checked' : r.checks.content ? 'unchanged' : 'CHANGED'}, registry ${r.checks.registry}`);
  process.exit(r.status === 'genuine' ? 0 : 1);
} else if (cmd === 'check' && target) {
  if (offline) fail('check asks the registry, so it cannot run with --offline.');
  const h = await sha256Hex(read(target));
  const d = await (await fetch(`${SITE}/v1/by-hash?h=${h}`)).json();
  if (!d.seals.length) { console.log(`NOT SEALED: nobody has sealed a file with fingerprint ${h}.`); process.exit(1); }
  for (const s of d.seals) console.log(`${s.revoked ? 'WITHDRAWN' : 'SEALED'}: by ${s.p === 'user' ? s.by : s.p}${s.emailDomainVerified ? ' (domain verified)' : ''} at ${s.t}${s.title ? `, "${s.title}"` : ''}, seal ${s.id}`);
  process.exit(d.seals.some((s) => !s.revoked) ? 0 : 1);
} else if (cmd === 'jws' && target) {
  const keys = await loadKeys();
  const { header, payload } = parseJws(target.trim());
  const key = keys.find((k) => k.kid === header.kid);
  const ok = key ? await verifyJws(target.trim(), key.jwk) : false;
  console.log(`${ok ? 'VALID' : 'NOT VALID'} (${header.typ || 'jws'}, key ${header.kid})`);
  console.log(JSON.stringify(payload, null, 2));
  process.exit(ok ? 0 : 1);
} else {
  console.log('Usage: seal verify <file.pdf> | seal check <file> | seal hash <file> | seal jws <token>   [--keys keys.json] [--offline]');
  process.exit(target === undefined && !cmd ? 0 : 2);
}
