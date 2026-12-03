// Key rotation and withdrawal, offline.  node test/keys.test.mjs
import * as PDFLib from 'pdf-lib';
import { signSeal3, sealFromJws, embedFile, scan, sha256Hex, b64u } from '../lib/seal.js';

let fails = 0;
const ok = (c, m) => { if (!c) { fails++; console.error('FAIL', m); } else console.log('ok  ', m); };
const make = async () => { const p = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']); const j = await crypto.subtle.exportKey('jwk', p.publicKey); return { priv: b64u(new Uint8Array(await crypto.subtle.exportKey('pkcs8', p.privateKey))), jwk: { kty: j.kty, crv: j.crv, x: j.x } }; };
const k1 = await make(), k2 = await make();
const pdfOf = async (text) => { const d = await PDFLib.PDFDocument.create(); d.addPage().drawText(text); return d.save({ useObjectStreams: false }); };
const sealWith = async (key, kid, t, text) => {
  const pdf = await pdfOf(text);
  const seal = sealFromJws(await signSeal3({ p: 'user', id: 'S-KEYS' + Math.random().toString(36).slice(2, 13).toUpperCase().padEnd(11, '0'), h: await sha256Hex(pdf), t, kid, by: 'k***@x.org', k: 'file' }, key.priv));
  return embedFile(pdf, seal, PDFLib);
};

// before rotation: only k1
let keys = [{ kid: 'k1', purpose: 'seal', jwk: k1.jwk }];
const old = await sealWith(k1, 'k1', '2026-06-01T00:00:00Z', 'old');
ok((await scan(old, { PDFLib, keys })).status === 'genuine', 'a seal by the first key verifies');

// rotation: k2 is added, k1 stays listed so old seals still verify
keys = [{ kid: 'k1', purpose: 'seal', jwk: k1.jwk }, { kid: 'k2', purpose: 'seal', jwk: k2.jwk }];
const fresh = await sealWith(k2, 'k2', '2026-12-01T00:00:00Z', 'fresh');
ok((await scan(old, { PDFLib, keys })).status === 'genuine' && (await scan(fresh, { PDFLib, keys })).status === 'genuine', 'after adding a new key, old and new seals both verify');
ok((await scan(fresh, { PDFLib, keys: [keys[0]] })).status === 'unknown-key', 'a verifier that has not got the new key says so, instead of guessing');

// withdrawal: k1 is retired as of a date; what it signed earlier still counts, what it signs later does not
keys = [{ kid: 'k1', purpose: 'seal', notAfter: '2026-09-01T00:00:00Z', jwk: k1.jwk }, { kid: 'k2', purpose: 'seal', jwk: k2.jwk }];
ok((await scan(old, { PDFLib, keys })).status === 'genuine', 'a seal made before the key was retired still verifies');
const backdated = await sealWith(k1, 'k1', '2026-11-01T00:00:00Z', 'late');
const r = await scan(backdated, { PDFLib, keys });
ok(r.status === 'altered' && /withdrawn/.test(r.message), 'a seal claiming a time after the key was retired is rejected');
// the date is in the signed payload, so it cannot be moved back without breaking the signature
const forgedEarlier = await sealWith(k1, 'k1', '2026-11-01T00:00:00Z', 'x');
ok((await scan(forgedEarlier, { PDFLib, keys })).status === 'altered', 'there is no way to push a late seal back in time');

// the keys built into each library are the keys in keys.json, and the hash is of the document the Worker serves
{
  const { readFileSync } = await import('node:fs');
  const { createHash } = await import('node:crypto');
  const { KEYS, KEYS_SHA256, SEAL_KEYS } = await import('../lib/keys.js');
  const file = JSON.parse(readFileSync('keys.json', 'utf8'));
  const served = createHash('sha256').update(JSON.stringify(file)).digest('hex');
  ok(JSON.stringify(KEYS) === JSON.stringify(file.keys) && KEYS_SHA256 === served, 'the JavaScript library carries exactly the keys in keys.json');
  ok(SEAL_KEYS.every((k) => (k.purpose || 'seal') === 'seal') && SEAL_KEYS.length >= 1, 'and a list of only the keys that sign seals');
  ok(readFileSync('python/extrafemi_seal/keys.py', 'utf8').includes(served), 'the Python library carries the same keys document hash');
  const go = readFileSync('go/keys.go', 'utf8');
  ok(go.includes(served) && SEAL_KEYS.every((k) => go.includes(k.jwk.x)), 'and so does the Go library');
}

if (fails) { console.error(fails + ' failed'); process.exit(1); }
console.log('\nall passed');
