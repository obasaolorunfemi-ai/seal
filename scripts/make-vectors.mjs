// Makes vectors/vectors.json: sealed files, certificates, proofs and notes with their expected results, from the
// JavaScript library, so the Python and Go libraries can be tested against it.  node scripts/make-vectors.mjs
import * as PDFLib from 'pdf-lib';
import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { signSeal3, sealFromJws, embedAny, makeSidecar, sha256Hex, b64u, canonicalize } from '../lib/seal.js';
import { buildBatch } from '../lib/batch.js';
import { memoryTree, leafHash, inclusionPath, consistencyPath } from '../lib/merkle.js';
import { checkpointBody, signNote } from '../lib/note.js';
import { cosign } from '../lib/cosign.js';

const B = (u8) => Buffer.from(u8).toString('base64');
const gen = async () => { const p = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']); const j = await crypto.subtle.exportKey('jwk', p.publicKey); return { p, priv: b64u(new Uint8Array(await crypto.subtle.exportKey('pkcs8', p.privateKey))), raw: new Uint8Array(await crypto.subtle.exportKey('raw', p.publicKey)), jwk: { kty: j.kty, crv: j.crv, x: j.x } }; };
const k1 = await gen(), k2 = await gen(), logk = await gen(), wit = await gen();
const keys = [{ kid: 'k1', purpose: 'seal', jwk: k1.jwk }, { kid: 'k2', purpose: 'seal', jwk: k2.jwk, notAfter: '2026-09-01T00:00:00Z' }];
const dir = mkdtempSync(join(tmpdir(), 'vec-'));
const T = '2026-12-03T10:00:00.000Z';
let n = 0;
const seal = async (bytes, kid = 'k1', k = k1, t = T) => sealFromJws(await signSeal3({ p: 'user', id: 'S-VEC' + String(++n).padStart(12, '0'), h: await sha256Hex(bytes), t, kid, by: 'v***@example.org', k: 'file' }, k.priv));

const pdf = await (async () => { const d = await PDFLib.PDFDocument.create(); d.addPage().drawText('Vector PDF'); return d.save({ useObjectStreams: false }); })();
execFileSync('python3', ['-c', `import zipfile
z=zipfile.ZipFile('${dir}/a.docx','w',zipfile.ZIP_DEFLATED)
z.writestr('[Content_Types].xml','<Types/>'); z.writestr('word/document.xml','<w:document>hi</w:document>'); z.close()`]);
const docx = new Uint8Array(readFileSync(join(dir, 'a.docx')));
const png = Uint8Array.from(Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==', 'base64'));
const txt = new TextEncoder().encode('plain text, sealed by certificate only\n');

const cases = [];
const add = async (name, bytes, expect, extra = {}) => cases.push({ name, file: B(bytes), expect, ...extra });
for (const [name, bytes] of [['pdf', pdf], ['docx', docx], ['png', png]]) {
  const s = await seal(bytes); const sealed = await embedAny(bytes, s, PDFLib);
  await add(`${name} sealed`, sealed, { status: 'genuine', id: s.id, by: s.by, h: s.h });
  const t = sealed.slice(); t[Math.floor(bytes.length / 2)] ^= 1;
  await add(`${name} with one changed byte`, t, { status: 'altered' });
}
{
  const s = await seal(txt);
  const side = makeSidecar(s, 'a.txt', txt.length);
  await add('text with its certificate', txt, { status: 'genuine', id: s.id }, { sidecar: side });
  await add('different text against that certificate', new TextEncoder().encode('different'), { status: 'altered' }, { sidecar: side });
}
{
  const s = await seal(pdf, 'k2', k2, '2026-11-01T00:00:00.000Z');          // after key k2 was retired
  await add('pdf signed by a key after it was withdrawn', await embedAny(pdf, s, PDFLib), { status: 'altered' });
  const old = await seal(pdf, 'k2', k2, '2026-06-01T00:00:00.000Z');        // before
  await add('pdf signed by that key before it was withdrawn', await embedAny(pdf, old, PDFLib), { status: 'genuine' });
}
{
  const s = await seal(png, 'k9', k1);
  await add('png with an unknown key id', await embedAny(png, s, PDFLib), { status: 'unknown-key' });
}

// a bare seal (JWS)
const j = await signSeal3({ p: 'user', id: 'S-VECJWS000000001', h: await sha256Hex('x'), t: T, kid: 'k1', by: 'j***@example.org', k: 'file' }, k1.priv);
const parts = j.split('.');
const jws = { token: j, valid: true, payload: JSON.parse(Buffer.from(parts[1], 'base64url').toString()), tampered: parts[0] + '.' + Buffer.from(canonicalize({ ...JSON.parse(Buffer.from(parts[1], 'base64url').toString()), by: 'x***@evil.org' })).toString('base64url') + '.' + parts[2], canonical: canonicalize({ b: [1, { z: null, a: 'é' }], a: 1e21 }), canonicalExpected: '{"a":1e+21,"b":[1,{"a":"é","z":null}]}' };

// a batch
const items = []; for (let i = 0; i < 11; i++) items.push(await sha256Hex('item ' + i));
const { root, receipts } = await buildBatch(items);
const bj = await signSeal3({ p: 'user', id: 'S-VECBATCH0000001', h: root, t: T, kid: 'k1', by: 'b***@example.org', k: 'batch', n: items.length }, k1.priv);
const batch = { receipts: receipts.map((r) => ({ seal: bj, index: r.index, size: items.length, h: r.h, path: r.path })), bad: [{ seal: bj, index: 3, size: items.length, h: await sha256Hex('another'), path: receipts[3].path }, { seal: bj, index: 4, size: items.length, h: receipts[3].h, path: receipts[3].path }] };

// merkle
const tree = memoryTree(); const leaves = []; for (let i = 0; i < 13; i++) { const l = await leafHash('entry ' + i); leaves.push(l); await tree.append(l); }
const merkle = { leaves, inclusion: [], consistency: [] };
for (const [m, size] of [[0, 1], [0, 13], [5, 13], [12, 13], [7, 8], [3, 6]]) merkle.inclusion.push({ leaf: leaves[m], index: m, size, path: await inclusionPath(m, size, tree.getNode), root: await tree.root(size) });
for (const [a, b] of [[1, 13], [4, 13], [6, 7], [8, 13], [13, 13]]) merkle.consistency.push({ size1: a, size2: b, path: await consistencyPath(a, b, tree.getNode), root1: await tree.root(a), root2: await tree.root(b) });

// a checkpoint note and a cosignature
const body = checkpointBody('vectors.example/log', 13, await tree.root(13));
const note = await signNote(body, 'vectors.example', logk.raw, logk.p.privateKey);
const co = await cosign(body, 'witness.example', wit.raw, wit.p.privateKey, 1796292000);
const notes = { name: 'vectors.example', logKey: B(logk.raw), note, size: 13, root: await tree.root(13), cosigned: note.replace(/\n+$/, '') + '\n' + co, witness: { name: 'witness.example', key: B(wit.raw) }, cosignTime: 1796292000, tampered: note.replace('\n13\n', '\n14\n') };

writeFileSync(new URL('../vectors/vectors.json', import.meta.url), JSON.stringify({ about: 'Generated by scripts/make-vectors.mjs. The keys are throwaway.', keys, cases, jws, batch, merkle, notes }, null, 1));
console.log('wrote vectors/vectors.json:', cases.length, 'file cases,', batch.receipts.length, 'receipts,', merkle.inclusion.length + merkle.consistency.length, 'proofs');
