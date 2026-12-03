// Extrafemi Seal: the library every product and the scanner share. No dependencies and no build
// step. Runs in a browser, a Worker and Node 20+ (it needs WebCrypto with Ed25519).
//
// What a seal is. A seal says "this product issued this document id, for content with this
// SHA 256 hash, at this time", and carries an Ed25519 signature from the Extrafemi key that made
// it. It is hidden inside the PDF in three places, none of them drawn on a page:
//   1. the document Info dictionary, key /ExtrafemiSeal (the seal, encoded)
//   2. the XMP metadata, which Acrobat shows under Document Properties, Additional Metadata
//   3. a hidden stream, /ExtrafemiPayload, holding the exact text the hash covers
// A scanner reads the seal, checks the signature against the published public key, hashes the
// hidden text again and compares, and asks the registry whether the seal was really issued.
//
// What it proves. That the sealed content, and the seal over it, are exactly what the product
// issued. It does not prove that what is drawn on the pages still matches the hidden content:
// someone can edit the visible text of a PDF and leave the hidden parts alone. Products should
// make the hidden content the same data the pages are drawn from, and say so.
//
// pdf-lib is passed in (PDFLib) so this file can be used with the browser global, an import or a
// Worker bundle, whichever the product already has.

export const VERSION = 1;
export const NS = 'https://seal.extrafemi.com/ns/1.0/';
export const PRODUCTS = ['fieldstone', 'whetstone', 'inkstone', 'signsecure'];
export const INFO_KEY = 'ExtrafemiSeal';
export const PAYLOAD_KEY = 'ExtrafemiPayload';

const enc = new TextEncoder();
const dec = new TextDecoder();

export const b64u = (bytes) => {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};
export const unb64u = (s) => {
  const t = String(s).replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(t + '='.repeat((4 - (t.length % 4)) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
};

export async function sha256Hex(data) {
  const bytes = typeof data === 'string' ? enc.encode(data) : data;
  const d = await crypto.subtle.digest('SHA-256', bytes);
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

// The exact bytes that are signed. Every field that matters is in it, so none can be swapped.
export const signedString = (s) => `extrafemi-seal/${VERSION}\n${s.p}\n${s.id}\n${s.h}\n${s.t}\n${s.kid}`;
export const encodeSeal = (seal) => b64u(enc.encode(JSON.stringify(seal)));
export const decodeSeal = (token) => JSON.parse(dec.decode(unb64u(token)));

export function validSealShape(s) {
  return !!s && s.v === VERSION && PRODUCTS.includes(s.p) && /^[A-Za-z0-9:_.-]{3,80}$/.test(s.id || '') &&
    /^[a-f0-9]{64}$/.test(s.h || '') && typeof s.t === 'string' && typeof s.kid === 'string' && typeof s.sig === 'string';
}

// ---- signing (the seal Worker only) ----
export async function signSeal(fields, privateKeyPkcs8Base64) {
  const key = await crypto.subtle.importKey('pkcs8', unb64u(privateKeyPkcs8Base64), { name: 'Ed25519' }, false, ['sign']);
  const seal = { v: VERSION, p: fields.p, id: fields.id, h: fields.h, t: fields.t, kid: fields.kid };
  seal.sig = b64u(new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, key, enc.encode(signedString(seal)))));
  return seal;
}

export async function verifySignature(seal, jwk) {
  try {
    const key = await crypto.subtle.importKey('jwk', jwk, { name: 'Ed25519' }, false, ['verify']);
    return await crypto.subtle.verify({ name: 'Ed25519' }, key, unb64u(seal.sig), enc.encode(signedString(seal)));
  } catch { return false; }
}

// ---- putting a seal in a PDF ----
const xmp = (seal, token) => `<?xpacket begin="﻿" id="W5M0MpCehiHzreSzNTczkc9d"?>
<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
<rdf:Description rdf:about="" xmlns:ef="${NS}" ef:Product="${seal.p}" ef:DocumentId="${seal.id}" ef:Hash="${seal.h}" ef:Issued="${seal.t}" ef:KeyId="${seal.kid}" ef:Seal="${token}"/>
</rdf:RDF></x:xmpmeta>
<?xpacket end="w"?>`;

export async function embed(pdfBytes, { seal, payload }, PDFLib) {
  if (!validSealShape(seal)) throw new Error('Not a valid seal.');
  const { PDFDocument, PDFName, PDFString } = PDFLib;
  const doc = await PDFDocument.load(pdfBytes, { updateMetadata: false });
  const token = encodeSeal(seal);
  const info = doc.getInfoDict();
  info.set(PDFName.of(INFO_KEY), PDFString.of(token));
  const body = doc.context.flateStream(enc.encode(payload));
  info.set(PDFName.of(PAYLOAD_KEY), doc.context.register(body));
  const meta = doc.context.stream(enc.encode(xmp(seal, token)), { Type: 'Metadata', Subtype: 'XML' });
  doc.catalog.set(PDFName.of('Metadata'), doc.context.register(meta));
  return doc.save({ useObjectStreams: false });
}

const textOf = (obj) => (obj && typeof obj.decodeText === 'function' ? obj.decodeText() : obj && obj.asString ? obj.asString() : '');

function streamBytes(stream, PDFLib) {
  if (!stream) return null;
  try {
    if (stream.dict && stream.dict.get(PDFLib.PDFName.of('Filter'))) return PDFLib.decodePDFRawStream(stream).decode();
    return stream.contents || (stream.getContents && stream.getContents()) || null;
  } catch { return null; }
}

// Reads the seal and the hidden text back out. Returns null when there is no seal at all.
export async function read(pdfBytes, PDFLib) {
  const { PDFDocument, PDFName } = PDFLib;
  const doc = await PDFDocument.load(pdfBytes, { ignoreEncryption: true, updateMetadata: false, throwOnInvalidObject: false });
  const info = doc.getInfoDict();
  let token = textOf(info.lookup(PDFName.of(INFO_KEY)));
  if (!token) {
    const m = doc.catalog.lookup(PDFName.of('Metadata'));
    const bytes = streamBytes(m, PDFLib);
    const x = bytes ? dec.decode(bytes) : '';
    const hit = x.match(/ef:Seal="([A-Za-z0-9_-]+)"/);
    if (hit) token = hit[1];
  }
  if (!token) return null;
  let seal = null;
  try { seal = decodeSeal(token); } catch { return { seal: null, token, payload: null }; }
  const pb = streamBytes(info.lookup(PDFName.of(PAYLOAD_KEY)), PDFLib);
  return { seal, token, payload: pb ? dec.decode(pb) : null };
}

// ---- scanning ----
// keys: [{ kid, jwk }] the published public keys. lookup(p, id) -> {registered, h, revoked} | null.
// status: genuine | altered | revoked | unknown-key | no-seal | unreadable
export async function scan(pdfBytes, { PDFLib, keys, lookup }) {
  let got;
  try { got = await read(pdfBytes, PDFLib); } catch { return { status: 'unreadable', message: 'This file could not be read as a PDF.' }; }
  if (!got) return { status: 'no-seal', message: 'This document has no Extrafemi seal.' };
  const { seal, payload } = got;
  if (!validSealShape(seal)) return { status: 'altered', message: 'The seal in this document is damaged.', seal };
  const key = (keys || []).find((k) => k.kid === seal.kid);
  if (!key) return { status: 'unknown-key', message: 'This seal was made with a key we do not recognise.', seal };
  const checks = { signature: await verifySignature(seal, key.jwk), content: null, registry: 'unchecked' };
  if (!checks.signature) return { status: 'altered', message: 'The signature does not match. The seal was changed or forged.', seal, checks };
  if (payload == null) return { status: 'altered', message: 'The sealed content has been removed from this document.', seal, checks };
  checks.content = (await sha256Hex(payload)) === seal.h;
  if (!checks.content) return { status: 'altered', message: 'The sealed content no longer matches its hash. The document was changed after it was sealed.', seal, checks };
  if (lookup) {
    try {
      const r = await lookup(seal.p, seal.id);
      if (r) {
        if (!r.registered) checks.registry = 'unregistered';
        else if (r.h !== seal.h) return { status: 'altered', message: 'The registry holds a different hash for this document id.', seal, checks: { ...checks, registry: 'mismatch' } };
        else if (r.revoked) return { status: 'revoked', message: 'The issuer has withdrawn this seal.', seal, checks: { ...checks, registry: 'revoked' } };
        else checks.registry = 'registered';
      }
    } catch { /* offline: the signature and content checks still stand */ }
  }
  const note = checks.registry === 'unregistered' ? ' The registry has no record of it, so treat it with care.' : checks.registry === 'unchecked' ? ' The registry could not be reached.' : '';
  return { status: 'genuine', message: 'The seal is genuine and the sealed content is unchanged.' + note, seal, checks };
}
