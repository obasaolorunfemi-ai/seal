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

export const VERSION = 1;        // payload seals: the hash covers hidden text (the products' own PDFs)
export const VERSION_FILE = 2;   // file seals: the hash covers the file's own bytes (anyone's PDF)
export const NS = 'https://seal.extrafemi.com/ns/1.0/';
export const PRODUCTS = ['fieldstone', 'whetstone', 'inkstone', 'signsecure'];
export const FILE_MARK = 'EXTRAFEMI-SEAL-V2 ';
export const VERSION_JWS = 3;      // seals as standard JWS: RFC 7515 signature over RFC 8785 canonical JSON
export const ISSUER = 'did:web:seal.extrafemi.com';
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
export const signedString = (s) => (s.v === VERSION_FILE
  ? `extrafemi-seal/2\n${s.p}\n${s.id}\n${s.h}\n${s.t}\n${s.kid}\n${s.by || ''}\n${s.k}`
  : `extrafemi-seal/1\n${s.p}\n${s.id}\n${s.h}\n${s.t}\n${s.kid}`);
export const encodeSeal = (seal) => b64u(enc.encode(JSON.stringify(seal && seal.v === VERSION_JWS ? { v: VERSION_JWS, jws: seal.jws } : seal)));
export const decodeSeal = (token) => JSON.parse(dec.decode(unb64u(token)));

export function validSealShape(s) {
  if (!s || typeof s !== 'object') return false;
  const common = /^[A-Za-z0-9:_.-]{3,80}$/.test(s.id || '') && /^[a-f0-9]{64}$/.test(s.h || '') &&
    typeof s.t === 'string' && typeof s.kid === 'string';
  if (!common) return false;
  if (s.v === VERSION) return PRODUCTS.includes(s.p) && typeof s.sig === 'string';
  if (s.v === VERSION_FILE) return (PRODUCTS.includes(s.p) || s.p === 'user') && s.k === 'file' && typeof s.sig === 'string' && typeof s.by === 'string' && s.by.length <= 120;
  // a JWS seal: from a product or a person, over a file or over hidden text
  return s.v === VERSION_JWS && typeof s.jws === 'string' && (PRODUCTS.includes(s.p) || s.p === 'user') && (s.k === 'file' || s.k === 'payload') && typeof s.by === 'string' && s.by.length <= 120;
}

// ---- signing (the seal Worker only) ----
export async function signSeal(fields, privateKeyPkcs8Base64) {
  const key = await crypto.subtle.importKey('pkcs8', unb64u(privateKeyPkcs8Base64), { name: 'Ed25519' }, false, ['sign']);
  const seal = fields.v === VERSION_FILE
    ? { v: VERSION_FILE, p: fields.p, id: fields.id, h: fields.h, t: fields.t, kid: fields.kid, by: fields.by || '', k: 'file' }
    : { v: VERSION, p: fields.p, id: fields.id, h: fields.h, t: fields.t, kid: fields.kid };
  seal.sig = b64u(new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, key, enc.encode(signedString(seal)))));
  return seal;
}

export async function verifySignature(seal, jwk) {
  try {
    const key = await crypto.subtle.importKey('jwk', jwk, { name: 'Ed25519' }, false, ['verify']);
    return await crypto.subtle.verify({ name: 'Ed25519' }, key, unb64u(seal.sig), enc.encode(signedString(seal)));
  } catch { return false; }
}

// ---- JWS seals (version 3): the standard form ----
// A seal is a JWS compact serialization (RFC 7515) signed with EdDSA (RFC 8037) whose payload is
// canonical JSON (RFC 8785). Any JOSE library can check it against the keys at /.well-known/jwks.json.

// RFC 8785 JSON Canonicalization Scheme: sorted keys, no whitespace, ECMAScript number and string forms.
export function canonicalize(v) {
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return '[' + v.map((x) => canonicalize(x === undefined ? null : x)).join(',') + ']';
  return '{' + Object.keys(v).filter((k) => v[k] !== undefined).sort().map((k) => JSON.stringify(k) + ':' + canonicalize(v[k])).join(',') + '}';
}

export function parseJws(jws) {
  const parts = String(jws).split('.');
  if (parts.length !== 3) throw new Error('Not a JWS.');
  const header = JSON.parse(dec.decode(unb64u(parts[0])));
  const payload = JSON.parse(dec.decode(unb64u(parts[1])));
  return { header, payload, signingInput: parts[0] + '.' + parts[1], sig: unb64u(parts[2]) };
}

export async function signJws(header, payload, privateKeyPkcs8Base64) {
  const key = await crypto.subtle.importKey('pkcs8', unb64u(privateKeyPkcs8Base64), { name: 'Ed25519' }, false, ['sign']);
  const input = b64u(enc.encode(JSON.stringify({ alg: 'EdDSA', ...header }))) + '.' + b64u(enc.encode(canonicalize(payload)));
  return input + '.' + b64u(new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, key, enc.encode(input))));
}

export async function verifyJws(jws, jwk) {
  try {
    const { signingInput, sig, header } = parseJws(jws);
    if (header.alg !== 'EdDSA') return false;
    const key = await crypto.subtle.importKey('jwk', jwk, { name: 'Ed25519' }, false, ['verify']);
    return await crypto.subtle.verify({ name: 'Ed25519' }, key, sig, enc.encode(signingInput));
  } catch { return false; }
}

// fields: { p, id, h, t, kid, by?, k }   returns the seal as a JWS string
export const signSeal3 = (fields, privateKeyPkcs8Base64) => signJws(
  { kid: fields.kid, typ: 'application/seal+jws' },
  { v: VERSION_JWS, iss: ISSUER, p: fields.p, id: fields.id, h: fields.h, alg: 'sha-256', t: fields.t, iat: Math.floor(Date.parse(fields.t) / 1000), by: fields.by || '', k: fields.k || 'file' },
  privateKeyPkcs8Base64);

// Turns a JWS seal into the plain object the rest of the library uses. Everything in it comes from the
// signed payload; nothing is taken from anywhere else.
export function sealFromJws(jws) {
  const { header, payload } = parseJws(jws);
  return { v: VERSION_JWS, jws, p: payload.p, id: payload.id, h: payload.h, t: payload.t, kid: header.kid, by: payload.by || '', k: payload.k };
}

// Works out which seal a document carries and whether its signature holds.
// Returns { seal, ok } or { status, message, seal? } when it can go no further.
async function resolveSeal(raw, keys) {
  const damaged = { status: 'altered', message: 'The seal in this document is damaged.' };
  if (typeof raw === 'string') raw = { v: VERSION_JWS, jws: raw };
  let seal = raw;
  if (raw && raw.v === VERSION_JWS) { try { seal = sealFromJws(raw.jws); } catch { return damaged; } }
  if (!validSealShape(seal)) return { ...damaged, seal: seal && seal.id ? seal : undefined };
  const key = (keys || []).find((k) => k.kid === seal.kid);
  if (!key) return { status: 'unknown-key', message: 'This seal was made with a key we do not recognise.', seal };
  const ok = seal.v === VERSION_JWS ? await verifyJws(seal.jws, key.jwk) : await verifySignature(seal, key.jwk);
  return { seal, ok };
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

// ---- file seals: the seal covers the file's own bytes, like an Adobe signature's byte range ----
//
// The seal is added as an incremental update: new bytes appended after the original file, which is
// left untouched. The seal's hash is the SHA 256 of exactly those original bytes, and the seal
// records how many there were. A scanner hashes that many bytes from the start of the file and
// compares. Change the original in any way (any page, any byte) and the hash no longer matches.
// Adding things after it (a signature, a form field, a note) is still fine, as with Adobe.
// Works on any PDF without encryption, whether it uses a classic or a compressed cross reference.

const latin1 = (s) => { const o = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) o[i] = s.charCodeAt(i) & 255; return o; };
const pad = (n, w) => String(n).padStart(w, '0');

function lastStartXref(bytes) {
  const tail = new TextDecoder('latin1').decode(bytes.subarray(Math.max(0, bytes.length - 2048)));
  const m = [...tail.matchAll(/startxref\s+(\d+)/g)].pop();
  if (!m) throw new Error('This PDF has no cross reference table.');
  return Number(m[1]);
}

export async function embedFile(pdfBytes, seal, PDFLib) {
  if (!validSealShape(seal) || seal.k !== 'file' || seal.v === VERSION) throw new Error('Not a file seal.');
  const { PDFDocument, PDFName, PDFRef } = PDFLib;
  let doc;
  try { doc = await PDFDocument.load(pdfBytes, { updateMetadata: false, throwOnInvalidObject: false }); }
  catch { throw new Error('This PDF is encrypted or could not be read, so it cannot be sealed.'); }
  const ctx = doc.context;
  const root = ctx.trailerInfo.Root;
  if (!root) throw new Error('This PDF has no catalog.');
  const prev = lastStartXref(pdfBytes);
  const prevHead = new TextDecoder('latin1').decode(pdfBytes.subarray(prev, prev + 4));
  const useStream = prevHead !== 'xref';

  // New objects must not reuse a number the file already uses, including the old cross reference
  // stream's own number, which pdf-lib does not list. /Size is one more than the highest in use.
  const latin = new TextDecoder('latin1');
  const sizes = [...(latin.decode(pdfBytes.subarray(Math.max(0, pdfBytes.length - 4096))) + latin.decode(pdfBytes.subarray(prev, prev + 2048))).matchAll(/\/Size\s+(\d+)/g)].map((m) => Number(m[1]));
  const sealNum = Math.max(ctx.largestObjectNumber + 1, ...sizes);
  const xrefNum = sealNum + 1;
  doc.catalog.set(PDFName.of('ExtrafemiSeal'), PDFRef.of(sealNum, 0));
  const catalog = doc.catalog.toString();

  const token = b64u(enc.encode(JSON.stringify({ seal: seal.v === VERSION_JWS ? seal.jws : seal, len: pdfBytes.length })));
  const content = FILE_MARK + token + '\n';
  const needNL = pdfBytes[pdfBytes.length - 1] !== 10 && pdfBytes[pdfBytes.length - 1] !== 13;
  const parts = [];
  let offset = pdfBytes.length;
  const push = (str) => { const b = latin1(str); parts.push(b); offset += b.length; return b.length; };
  if (needNL) push('\n');
  const sealOff = offset;
  push(`${sealNum} 0 obj\n<< /Type /ExtrafemiSeal /Length ${content.length} >>\nstream\n${content}endstream\nendobj\n`);
  const catOff = offset;
  push(`${root.objectNumber} ${root.generationNumber} obj\n${catalog}\nendobj\n`);

  const extra = (ctx.trailerInfo.Info ? ` /Info ${ctx.trailerInfo.Info.toString()}` : '') + (ctx.trailerInfo.ID ? ` /ID ${ctx.trailerInfo.ID.toString()}` : '');
  const xrefOff = offset;
  if (!useStream) {
    push(`xref\n${root.objectNumber} 1\n${pad(catOff, 10)} ${pad(root.generationNumber, 5)} n \n${sealNum} 1\n${pad(sealOff, 10)} 00000 n \n` +
      `trailer\n<< /Size ${sealNum + 1} /Root ${root.toString()} /Prev ${prev}${extra} >>\nstartxref\n${xrefOff}\n%%EOF\n`);
  } else {
    // a cross reference stream: one row per changed object, 1 byte type, 4 byte offset, 2 byte generation
    const row = (off, gen) => [1, (off >>> 24) & 255, (off >>> 16) & 255, (off >>> 8) & 255, off & 255, (gen >>> 8) & 255, gen & 255];
    const data = Uint8Array.from([...row(catOff, root.generationNumber), ...row(sealOff, 0), ...row(xrefOff, 0)]);
    const dict = `<< /Type /XRef /Size ${xrefNum + 1} /W [1 4 2] /Index [${root.objectNumber} 1 ${sealNum} 2] /Root ${root.toString()} /Prev ${prev}${extra} /Length ${data.length} >>`;
    push(`${xrefNum} 0 obj\n${dict}\nstream\n`);
    parts.push(data); offset += data.length;
    push(`\nendstream\nendobj\nstartxref\n${xrefOff}\n%%EOF\n`);
  }
  const out = new Uint8Array(offset);
  out.set(pdfBytes, 0);
  let at = pdfBytes.length;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
}

// Finds the file seal appended to a PDF, or null.
export function readFileSeal(bytes) {
  const text = new TextDecoder('latin1').decode(bytes);
  const at = text.lastIndexOf(FILE_MARK);
  if (at < 0) return null;
  const m = /^[A-Za-z0-9_-]+/.exec(text.slice(at + FILE_MARK.length, at + FILE_MARK.length + 400000));
  if (!m) return null;
  try {
    const { seal, len } = JSON.parse(dec.decode(unb64u(m[0])));
    return { seal, len, token: m[0], at };
  } catch { return { seal: null, len: 0, token: m[0], at }; }
}

async function scanFileSeal(bytes, found, { keys, lookup }) {
  const { len } = found;
  const r = await resolveSeal(found.seal, keys);
  if (r.status) return r;
  const { seal } = r;
  if (seal.k !== 'file') return { status: 'altered', message: 'The seal in this document is damaged.', seal };
  const checks = { signature: r.ok, content: null, registry: 'unchecked' };
  if (!checks.signature) return { status: 'altered', message: 'The signature does not match. The seal was changed or forged.', seal, checks };
  if (!(len > 0 && len <= bytes.length)) return { status: 'altered', message: 'The seal does not fit this file. The document was changed after it was sealed.', seal, checks };
  checks.content = (await sha256Hex(bytes.subarray(0, len))) === seal.h;
  if (!checks.content) return { status: 'altered', message: 'The document no longer matches what was sealed. It was changed after it was sealed.', seal, checks };
  // The seal's own section ends at the first %%EOF after it. Anything beyond that was added later.
  const text = new TextDecoder('latin1').decode(bytes.subarray(found.at));
  const eof = text.indexOf('%%EOF');
  const added = eof >= 0 && text.slice(eof + 5).trim().length > 0;
  return finish(seal, checks, lookup, added ? ' It was added to after it was sealed (a note, a signature or a form field), but nothing sealed was changed.' : '');
}

async function finish(seal, checks, lookup, extraNote = '') {
  if (lookup) {
    try {
      const r = await lookup(seal.p, seal.id);
      if (r) {
        if (!r.registered) checks.registry = 'unregistered';
        else if (r.h !== seal.h) return { status: 'altered', message: 'The registry holds a different hash for this seal.', seal, checks: { ...checks, registry: 'mismatch' }, record: r };
        else if (r.revoked) return { status: 'revoked', message: 'The sealer has withdrawn this seal.', seal, checks: { ...checks, registry: 'revoked' }, record: r };
        else { checks.registry = 'registered'; checks.record = r; }
      }
    } catch { /* offline: the signature and content checks still stand */ }
  }
  const note = checks.registry === 'unregistered' ? ' The registry has no record of it, so treat it with care.' : checks.registry === 'unchecked' ? ' The registry could not be reached.' : '';
  return { status: 'genuine', message: 'The seal is genuine and the sealed content is unchanged.' + extraNote + note, seal, checks, record: checks.record };
}

// ---- scanning ----
// keys: [{ kid, jwk }] the published public keys. lookup(p, id) -> {registered, h, revoked} | null.
// status: genuine | altered | revoked | unknown-key | no-seal | unreadable
export async function scan(pdfBytes, { PDFLib, keys, lookup }) {
  const filed = readFileSeal(pdfBytes);
  if (filed) return scanFileSeal(pdfBytes, filed, { keys, lookup });
  let got;
  try { got = await read(pdfBytes, PDFLib); } catch { return { status: 'unreadable', message: 'This file could not be read as a PDF.' }; }
  if (!got) return { status: 'no-seal', message: 'This document has no Extrafemi seal.' };
  const { payload } = got;
  const r = await resolveSeal(got.seal, keys);
  if (r.status) return r;
  const { seal } = r;
  const checks = { signature: r.ok, content: null, registry: 'unchecked' };
  if (!checks.signature) return { status: 'altered', message: 'The signature does not match. The seal was changed or forged.', seal, checks };
  if (payload == null) return { status: 'altered', message: 'The sealed content has been removed from this document.', seal, checks };
  checks.content = (await sha256Hex(payload)) === seal.h;
  if (!checks.content) return { status: 'altered', message: 'The sealed content no longer matches its hash. The document was changed after it was sealed.', seal, checks };
  return finish(seal, checks, lookup);
}
