// The standards faces of the live Worker: log proofs, checkpoints, JWKS, DID, credentials, revocations.
//   npm run dev (MAIL_MOCK=1, USER_DAILY_LIMIT=5 in .dev.vars), then: node test/log.test.mjs http://localhost:8787
import * as jose from 'jose';
import { sha256Hex, unb64u, sealFromJws, canonicalize } from '../lib/seal.js';
import { leafHash, verifyInclusion, verifyConsistency } from '../lib/merkle.js';
import { verifyNote } from '../lib/note.js';
import { readResponse } from '../lib/tsr.js';

const BASE = process.argv[2] || 'http://localhost:8787';
let fails = 0;
const ok = (c, m) => { if (!c) { fails++; console.error('FAIL', m); } else console.log('ok  ', m); };
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const H = (c) => ({ 'content-type': 'application/json', origin: BASE, ...(c ? { cookie: c } : {}) });
const post = (p, b, c) => fetch(BASE + p, { method: 'POST', headers: H(c), body: JSON.stringify(b) });
const get = (p, c) => fetch(BASE + p, { headers: c ? { cookie: c } : {} });
const takeDown = (id) => fetch(BASE + '/v1/admin/revoke', { method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer ' + (process.env.ADMIN_KEY || 'dev-admin-key-dev-admin-key-1234') }, body: JSON.stringify({ p: 'user', id }) });
const stamp = Date.now();

// each account may seal only a few files a day, so rotate accounts
const cookies = [];
async function account(n) {
  if (cookies[n]) return cookies[n];
  const email = `log${stamp}x${n}@example.com`;
  await post('/v1/auth/request', { email });
  const code = (await (await get('/__dev/mail')).json()).filter((m) => m.email === email).pop().code;
  return (cookies[n] = ((await post('/v1/auth/verify', { email, code })).headers.get('set-cookie') || '').split(';')[0]);
}
const seal = async (n) => (await (await post('/v1/seal', { h: await sha256Hex('log' + stamp + n), title: 't' + n }, await account(Math.floor(n / 4)))).json());
const cookie = await account(0);

// keys in three standard places agree
const jw = (await (await get('/.well-known/jwks.json')).json()).keys;
const did = await (await get('/.well-known/did.json')).json();
const legacy = (await (await get('/.well-known/seal-keys.json')).json()).keys;
ok(jw[0].kty === 'OKP' && jw[0].crv === 'Ed25519' && jw[0].alg === 'EdDSA' && jw[0].use === 'sig' && !('d' in jw[0]), 'JWKS: the public key in standard form, no private part');
ok(did.id === 'did:web:seal.extrafemi.com' && did.verificationMethod[0].publicKeyJwk.x === jw[0].x && did.assertionMethod[0].endsWith('#' + jw[0].kid), 'DID document: did:web with the same key');
ok(legacy[0].jwk.x === jw[0].x, 'the older keys file agrees');

// seals, their JWS, the log
const s1 = await seal(1);
ok(s1.seal.v === 3 && s1.log.index >= 0, 'a new seal is a JWS and is put in the log');
const pub = await jose.importJWK({ ...jw[0] }, 'EdDSA');
ok(!!(await jose.compactVerify(s1.seal.jws, pub).catch(() => null)), 'its JWS verifies with the jose library and the published JWKS');
for (let i = 2; i <= 6; i++) await seal(i);
const proof = await (await get(`/v1/log/proof?p=user&id=${s1.seal.id}`)).json();
const lk = await (await get('/log/key')).json();
const pubRaw = Uint8Array.from(atob(lk.publicKey), (c) => c.charCodeAt(0));
const note = await verifyNote(proof.checkpoint, 'seal.extrafemi.com', pubRaw);
ok(note && note.size === proof.size && note.root === proof.root, 'the checkpoint is a valid C2SP signed note over the root');
ok(await verifyInclusion(await leafHash(proof.jws), proof.index, proof.size, proof.path, proof.root), 'an inclusion proof checks out from the seal alone');
ok(!(await verifyInclusion(await leafHash(proof.jws + 'x'), proof.index, proof.size, proof.path, proof.root)), 'a different seal does not verify against that proof');
const before = await (await get('/v1/log/proof?p=user&id=' + s1.seal.id)).json();
await seal(7); await seal(8);
const cons = await (await get(`/v1/log/consistency?from=${before.size}&to=${before.size + 2}`)).json();
ok(await verifyConsistency(before.size, before.size + 2, cons.path, before.root, cons.toRoot) && cons.fromRoot === before.root, 'a consistency proof shows the log only grew');

// the daily anchor (needs the network: tolerate its absence)
const today = new Date().toISOString().slice(0, 10);
let day = null;
for (let i = 0; i < 12; i++) { day = await (await get('/log/daily/' + today)).json(); if (day.timestamps && day.timestamps.length) break; await wait(2500); }
ok(day.day === today && day.size >= 1 && !!(await verifyNote(day.checkpoint, 'seal.extrafemi.com', pubRaw)), 'a daily checkpoint is fixed and signed');
if (day.timestamps && day.timestamps.length) {
  const tsr = new Uint8Array(await (await get(`/log/daily/${today}.tsr?tsa=${day.timestamps[0].tsa}`)).arrayBuffer());
  const info = readResponse(tsr);
  ok(info.ok && info.digest === day.digest && /^\d{4}-/.test(info.genTime), `RFC 3161: ${day.timestamps.length} authority time stamp(s) over the checkpoint (${day.timestamps.map((t) => t.tsa).join(', ')})`);
} else console.log('skip RFC 3161 anchor check (no time stamping authority reachable)');
if (day.opentimestamps) {
  ok(['pending', 'bitcoin'].includes(day.opentimestamps.status), 'the day reports whether its Bitcoin proof is pending or confirmed');
  const ots = new Uint8Array(await (await get(`/log/daily/${today}.ots`)).arrayBuffer());
  ok(ots[0] === 0 && new TextDecoder().decode(ots.slice(1, 15)) === 'OpenTimestamps' && [...ots.slice(33, 65)].map((x) => x.toString(16).padStart(2, '0')).join('') === day.digest, 'OpenTimestamps: a .ots file over the same digest');
} else console.log('skip OpenTimestamps anchor check (no calendar reachable)');


// the public export and a full audit by an independent client
const pg = await (await get('/log/leaves?start=0&limit=3')).json();
ok(pg.leaves.length === 3 && pg.leaves[0].index === 0 && pg.next === 3 && pg.size >= 8, 'the log can be downloaded page by page');
const leaf0 = await leafHash(pg.leaves[0].jws);
ok(await verifyInclusion(leaf0, 0, proof.size, await (await get(`/v1/log/proof?p=user&id=${sealFromJws(pg.leaves[0].jws).id}`)).json().then((x) => x.path), (await (await get(`/v1/log/proof?p=user&id=${sealFromJws(pg.leaves[0].jws).id}`)).json()).root), 'an exported leaf matches its own inclusion proof');
const { spawnSync } = await import('node:child_process');
const aud = spawnSync('node', ['bin/seal.mjs', 'audit'], { encoding: 'utf8', env: { ...process.env, SEAL_URL: BASE } });
ok(aud.status === 0 && /MATCHES/.test(aud.stdout) && /0 bad signatures/.test(aud.stdout), 'the command line audit rebuilds the tree and finds it matches the signed checkpoint: ' + aud.stdout.trim().split('\n')[0]);

// credential
const cr = await (await get(`/v1/credential?p=user&id=${s1.seal.id}`)).json();
const vcv = await jose.compactVerify(cr.credential, pub);
const vc = JSON.parse(new TextDecoder().decode(vcv.payload));
ok(vcv.protectedHeader.typ === 'vc+jwt' && vc['@context'][0] === 'https://www.w3.org/ns/credentials/v2' && vc.issuer === 'did:web:seal.extrafemi.com' && vc.credentialSubject.id === 'urn:sha256:' + s1.seal.h, 'the credential is a W3C VC 2.0 secured as vc+jwt, verifiable with the same key');

// revocation list
await takeDown(s1.seal.id);
const rv = await (await get('/v1/revoked')).text();
const rvv = await jose.compactVerify(rv, pub);
ok(JSON.parse(new TextDecoder().decode(rvv.payload)).revoked.includes('user:' + s1.seal.id), 'the signed revocation list names the withdrawn seal');

// security.txt (RFC 9116)
const sec = await (await get('/.well-known/security.txt')).text();
ok(/^Contact: https:\/\/extrafemi\.com\/contact$/m.test(sec) && /^Expires: \d{4}-\d\d-\d\dT/m.test(sec) && /^Policy: /m.test(sec), 'security.txt has Contact, Expires and Policy');

if (fails) { console.error(fails + ' failed'); process.exit(1); }
console.log('\nall passed');
