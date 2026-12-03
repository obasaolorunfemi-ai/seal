// The standards the seal is built on, checked against independent implementations where one exists:
//   RFC 8785 (JCS), RFC 7515/8037 (JWS with EdDSA, checked with the `jose` library),
//   RFC 6962/9162 (Merkle proofs, checked against a plain reference tree), C2SP signed notes, RFC 3161, OpenTimestamps.
import * as PDFLib from 'pdf-lib';
import * as jose from 'jose';
import { execFileSync } from 'node:child_process';
import { canonicalize, signSeal3, sealFromJws, parseJws, signJws, verifyJws, embedFile, embed, scan, sha256Hex, b64u, unb64u } from '../lib/seal.js';
import { leafHash, nodeHash, memoryTree, inclusionPath, consistencyPath, verifyInclusion, verifyConsistency, emptyRoot } from '../lib/merkle.js';
import { checkpointBody, signNote, verifyNote } from '../lib/note.js';
import { buildRequest, readResponse } from '../lib/tsr.js';
import { buildOts } from '../lib/ots.js';

let fails = 0;
const ok = (c, m) => { if (!c) { fails++; console.error('FAIL', m); } else console.log('ok  ', m); };
const hex = (u) => [...u].map((x) => x.toString(16).padStart(2, '0')).join('');

// ---- RFC 8785 ----
const vec = { '€': 'Euro Sign', '\r': 'Carriage Return', 'דּ': 'Hebrew Letter Dalet With Dagesh', '1': 'One', '😀': 'Emoji: Grinning Face', '\u0080': 'Control', 'ö': 'Latin Small Letter O With Diaeresis' };
const order = ['\r', '1', '\u0080', '\u00f6', '\u20ac', '\ud83d\ude00', '\ufb33'];
ok(canonicalize(vec) === '{' + order.map((k) => JSON.stringify(k) + ':' + JSON.stringify(vec[k])).join(',') + '}', 'JCS: keys sort by UTF 16 code unit (RFC 8785 appendix B order)');
ok(canonicalize({ b: [3, { z: 1, a: null }], a: 'x', c: undefined, n: 1e21, m: 0.000001 }) === '{"a":"x","b":[3,{"a":null,"z":1}],"m":0.000001,"n":1e+21}', 'JCS: no whitespace, undefined dropped, ECMAScript numbers');

// ---- keys ----
const pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
const priv = b64u(new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey)));
const jwkFull = await crypto.subtle.exportKey('jwk', pair.publicKey);
const jwk = { kty: jwkFull.kty, crv: jwkFull.crv, x: jwkFull.x };
const keys = [{ kid: 'k1', jwk }];

// ---- JWS seals, checked by an independent library ----
const h = await sha256Hex('some file');
const jws = await signSeal3({ p: 'user', id: 'S-AAAAAAAAAAAAAAAA', h, t: '2026-12-03T10:00:00.000Z', kid: 'k1', by: 'a***@x.org', k: 'file' }, priv);
const viaJose = await jose.compactVerify(jws, await jose.importJWK({ ...jwk, alg: 'EdDSA' }, 'EdDSA')).catch(() => null);
ok(!!viaJose, 'a seal verifies with the independent `jose` library, using only the published key');
const payload = JSON.parse(new TextDecoder().decode(viaJose.payload));
ok(payload.iss === 'did:web:seal.extrafemi.com' && payload.h === h && viaJose.protectedHeader.kid === 'k1' && viaJose.protectedHeader.alg === 'EdDSA', 'the payload and header are standard JWS claims');
ok(new TextDecoder().decode(viaJose.payload) === canonicalize(payload), 'the signed payload is canonical JSON');
const seal = sealFromJws(jws);
ok(seal.v === 3 && seal.p === 'user' && seal.by === 'a***@x.org' && seal.kid === 'k1', 'the seal object is read only from the signed payload');

// file seal in a PDF
const d = await PDFLib.PDFDocument.create(); d.addPage().drawText('v3'); const pdf = await d.save({ useObjectStreams: false });
const fseal = sealFromJws(await signSeal3({ p: 'user', id: 'S-BBBBBBBBBBBBBBBB', h: await sha256Hex(pdf), t: new Date().toISOString(), kid: 'k1', by: 'b***@x.org', k: 'file' }, priv));
const sealed = await embedFile(pdf, fseal, PDFLib);
let r = await scan(sealed, { PDFLib, keys });
ok(r.status === 'genuine' && r.seal.v === 3 && r.checks.content === true, 'a JWS file seal scans as genuine');
const bad = sealed.slice(); bad[30] ^= 1;
ok((await scan(bad, { PDFLib, keys })).status === 'altered', 'a changed byte is detected');
// forged: a JWS with the payload swapped but the old signature
const parts = fseal.jws.split('.'); const swapped = { ...parseJws(fseal.jws).payload, by: 'x***@evil.org' };
const forgedJws = parts[0] + '.' + b64u(new TextEncoder().encode(canonicalize(swapped))) + '.' + parts[2];
ok((await scan(await embedFile(pdf, sealFromJws(forgedJws), PDFLib), { PDFLib, keys })).status === 'altered', 'a JWS whose payload was swapped fails');
// alg none / wrong alg
const none = b64u(new TextEncoder().encode('{"alg":"none","kid":"k1"}')) + '.' + parts[1] + '.';
ok(!(await verifyJws(none, jwk)), 'alg none is refused');

// payload (product) seal as JWS
const pl = 'hidden text'; const pseal = sealFromJws(await signSeal3({ p: 'fieldstone', id: 'FST-2026-ABCD-12345678', h: await sha256Hex(pl), t: new Date().toISOString(), kid: 'k1', k: 'payload' }, priv));
const d2 = await PDFLib.PDFDocument.create(); d2.addPage();
r = await scan(await embed(await d2.save(), { seal: pseal, payload: pl }, PDFLib), { PDFLib, keys });
ok(r.status === 'genuine' && r.seal.v === 3, 'a JWS payload seal scans as genuine');
ok((await scan(await embed(await d2.save(), { seal: pseal, payload: pl + '!' }, PDFLib), { PDFLib, keys })).status === 'altered', 'changed hidden text is detected');

// ---- Merkle (RFC 6962 / 9162), against a plain reference ----
const refRoot = async (ls) => { if (ls.length === 0) return emptyRoot(); if (ls.length === 1) return ls[0]; let k = 1; while (k * 2 < ls.length) k *= 2; return nodeHash(await refRoot(ls.slice(0, k)), await refRoot(ls.slice(k))); };
const tree = memoryTree(); const leaves = [];
for (let i = 0; i < 70; i++) { const l = await leafHash('entry ' + i); leaves.push(l); await tree.append(l); }
let rootsOk = true, inclOk = true, consOk = true, negOk = true;
for (const n of [1, 2, 3, 4, 5, 7, 8, 9, 16, 33, 63, 64, 70]) {
  const root = await tree.root(n);
  if (root !== await refRoot(leaves.slice(0, n))) rootsOk = false;
  for (let m = 0; m < n; m++) {
    const p = await inclusionPath(m, n, tree.getNode);
    if (!(await verifyInclusion(leaves[m], m, n, p, root))) inclOk = false;
    if (n > 1 && (await verifyInclusion(leaves[(m + 1) % n === m ? 0 : (m + 1) % n], m, n, p, root))) negOk = false;
  }
  for (let m = 1; m <= n; m++) {
    const p = await consistencyPath(m, n, tree.getNode);
    if (!(await verifyConsistency(m, n, p, await tree.root(m), root))) consOk = false;
    if (m < n && (await verifyConsistency(m, n, p, await leafHash('x'), root))) negOk = false;
  }
}
ok(rootsOk, 'Merkle: roots built incrementally match a plain reference tree');
ok(inclOk, 'Merkle: every inclusion proof verifies');
ok(consOk, 'Merkle: every consistency proof verifies');
ok(negOk, 'Merkle: a wrong entry or a wrong earlier root never verifies');

// ---- C2SP signed note ----
const pub = new Uint8Array(unb64u(jwk.x));
const body = checkpointBody('seal.extrafemi.com/log', 70, await tree.root(70));
const note = await signNote(body, 'seal.extrafemi.com', pub, pair.privateKey);
ok(note.includes('\n— seal.extrafemi.com '), 'a checkpoint note has the signed note layout');
const vn = await verifyNote(note, 'seal.extrafemi.com', pub);
ok(vn && vn.size === 70 && vn.root === await tree.root(70) && vn.origin === 'seal.extrafemi.com/log', 'the note verifies and yields origin, size and root');
ok(!(await verifyNote(note.replace('\n70\n', '\n71\n'), 'seal.extrafemi.com', pub)), 'a changed checkpoint fails');
ok(!(await verifyNote(note, 'other.example', pub)), 'a note is bound to its key name');

// ---- RFC 3161 request ----
const dig = Uint8Array.from({ length: 32 }, (_, i) => i * 7 % 256);
const req = buildRequest(dig);
if (process.env.TS_QUERY_CHECK !== '0') {
  try {
    const out = execFileSync('openssl', ['ts', '-query', '-digest', hex(dig), '-sha256', '-cert', '-no_nonce'], { stdio: ['ignore', 'pipe', 'ignore'] });
    ok(hex(out) === hex(req), 'RFC 3161: our timestamp request is byte for byte what OpenSSL builds');
  } catch { console.log('skip OpenSSL timestamp request comparison (this OpenSSL has no ts command)'); }
}
ok(req[0] === 0x30 && hex(req).includes('0609608648016503040201') && hex(req).endsWith('0101ff'), 'RFC 3161: request is a SHA 256 TimeStampReq asking for the certificate');

// ---- OpenTimestamps file ----
const ots = buildOts(dig, Uint8Array.of(0xff, 0x08, 1, 2, 3));
ok(hex(ots.slice(0, 31)) === '004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e89294' && ots[31] === 1 && ots[32] === 8 && hex(ots.slice(33, 65)) === hex(dig), 'OpenTimestamps: a standard .ots header with the SHA 256 digest');

if (fails) { console.error(fails + ' failed'); process.exit(1); }
console.log('\nall passed');
