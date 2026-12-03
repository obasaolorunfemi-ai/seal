// node test/seal.test.mjs
import * as PDFLib from 'pdf-lib';
import { signSeal, embed, read, scan, sha256Hex, b64u, encodeSeal, decodeSeal, VERSION } from '../lib/seal.js';

let fails = 0;
const ok = (c, m) => { if (!c) { fails++; console.error('FAIL', m); } else console.log('ok  ', m); };

// a throwaway key
const pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
const priv = b64u(new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey)));
const jwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
const keys = [{ kid: 'k1', jwk: { kty: jwk.kty, crv: jwk.crv, x: jwk.x } }];

async function makePdf() {
  const d = await PDFLib.PDFDocument.create(); d.addPage().drawText('Hello'); return d.save();
}
const payload = 'FIELDSTONE AI DISCLOSURE REPORT\nReport ID: FST-2026-TEST\n' + 'x'.repeat(50000);
const h = await sha256Hex(payload);
const seal = await signSeal({ p: 'fieldstone', id: 'FST-2026-TEST', h, t: '2026-12-03T10:00:00Z', kid: 'k1' }, priv);
const sealed = await embed(await makePdf(), { seal, payload }, PDFLib);
const registry = (over) => async () => ({ registered: true, h, revoked: false, ...over });

let r = await scan(sealed, { PDFLib, keys, lookup: registry() });
ok(r.status === 'genuine' && r.checks.registry === 'registered', 'a sealed PDF scans as genuine');
const got = await read(sealed, PDFLib);
ok(got.payload === payload && got.seal.id === 'FST-2026-TEST', 'the hidden text and seal read back exactly');
ok(new TextDecoder('latin1').decode(sealed).includes('ef:Seal='), 'the seal is in the XMP metadata');

// still genuine after another tool re-saves it with object streams
const doc = await PDFLib.PDFDocument.load(sealed); doc.setTitle('renamed');
const resaved = await doc.save({ useObjectStreams: true });
r = await scan(resaved, { PDFLib, keys });
ok(r.status === 'genuine' && r.checks.registry === 'unchecked', 'still genuine after a re-save, registry unchecked when offline');

// tampering
const alteredPayload = await embed(await makePdf(), { seal, payload: payload + ' edited' }, PDFLib);
ok((await scan(alteredPayload, { PDFLib, keys })).status === 'altered', 'changed hidden content is altered');
const forged = { ...seal, h: await sha256Hex('other') };
const forgedPdf = await embed(await makePdf(), { seal: forged, payload: 'other' }, PDFLib);
ok((await scan(forgedPdf, { PDFLib, keys })).status === 'altered', 'a seal with a changed hash fails its signature');
const other = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
const otherPriv = b64u(new Uint8Array(await crypto.subtle.exportKey('pkcs8', other.privateKey)));
const sealB = await signSeal({ p: 'fieldstone', id: 'FST-2026-TEST', h, t: '2026-12-03T10:00:00Z', kid: 'k1' }, otherPriv);
ok((await scan(await embed(await makePdf(), { seal: sealB, payload }, PDFLib), { PDFLib, keys })).status === 'altered', 'a seal signed by another key is rejected');
const sealK = await signSeal({ p: 'fieldstone', id: 'FST-2026-TEST', h, t: '2026-12-03T10:00:00Z', kid: 'k9' }, priv);
ok((await scan(await embed(await makePdf(), { seal: sealK, payload }, PDFLib), { PDFLib, keys })).status === 'unknown-key', 'an unknown key id is reported');
ok((await scan(await makePdf(), { PDFLib, keys })).status === 'no-seal', 'a plain PDF has no seal');
ok((await scan(new TextEncoder().encode('not a pdf'), { PDFLib, keys })).status === 'unreadable', 'junk is unreadable');

// registry
ok((await scan(sealed, { PDFLib, keys, lookup: registry({ revoked: true }) })).status === 'revoked', 'a revoked seal is reported');
ok((await scan(sealed, { PDFLib, keys, lookup: registry({ h: 'b'.repeat(64) }) })).status === 'altered', 'a registry hash mismatch is altered');
r = await scan(sealed, { PDFLib, keys, lookup: async () => ({ registered: false }) });
ok(r.status === 'genuine' && r.checks.registry === 'unregistered', 'an unregistered seal is flagged');

// the seal token round trip
ok(decodeSeal(encodeSeal(seal)).sig === seal.sig && seal.v === VERSION, 'the seal encodes and decodes');

if (fails) { console.error(fails + ' failed'); process.exit(1); }
console.log('\nall passed');
