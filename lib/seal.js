// Seal: the library every product and the scanner share. No dependencies and no build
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
export const PRODUCTS = ['fieldstone', 'whetstone', 'inkstone', 'signsecure', 'touchstone', 'keystone', 'wakafire', 'timer'];
export const SYSTEM = ['seal'];   // issuers that are the service itself: it seals its own public keys document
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
export const encodeSeal = (seal) => b64u(enc.encode(JSON.stringify(seal && seal.v === VERSION_JWS ? { v: VERSION_JWS, jws: seal.jws, ...(seal.pq ? { pq: seal.pq } : {}) } : seal)));
export const decodeSeal = (token) => JSON.parse(dec.decode(unb64u(token)));

export function validSealShape(s) {
  if (!s || typeof s !== 'object') return false;
  const common = /^[A-Za-z0-9:_.-]{3,80}$/.test(s.id || '') && /^[a-f0-9]{64}$/.test(s.h || '') &&
    typeof s.t === 'string' && typeof s.kid === 'string';
  if (!common) return false;
  if (s.v === VERSION) return PRODUCTS.includes(s.p) && typeof s.sig === 'string';
  if (s.v === VERSION_FILE) return (PRODUCTS.includes(s.p) || s.p === 'user') && s.k === 'file' && typeof s.sig === 'string' && typeof s.by === 'string' && s.by.length <= 120;
  // a JWS seal: from a product or a person, over a file or over hidden text
  return s.v === VERSION_JWS && typeof s.jws === 'string' && (PRODUCTS.includes(s.p) || s.p === 'user' || SYSTEM.includes(s.p)) && (s.k === 'file' || s.k === 'payload' || (s.k === 'batch' && Number.isInteger(s.n) && s.n >= 1)) && typeof s.by === 'string' && s.by.length <= 120;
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
  { v: VERSION_JWS, iss: ISSUER, p: fields.p, id: fields.id, h: fields.h, alg: 'sha-256', t: fields.t, iat: Math.floor(Date.parse(fields.t) / 1000), by: fields.by || '', k: fields.k || 'file', n: fields.k === 'batch' ? fields.n : undefined },
  privateKeyPkcs8Base64);

// Turns a JWS seal into the plain object the rest of the library uses. Everything in it comes from the
// signed payload; nothing is taken from anywhere else.
export function sealFromJws(jws) {
  const { header, payload } = parseJws(jws);
  const seal = { v: VERSION_JWS, jws, p: payload.p, id: payload.id, h: payload.h, t: payload.t, kid: header.kid, by: payload.by || '', k: payload.k };
  if (payload.n !== undefined) seal.n = payload.n;
  return seal;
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
  // A retired or compromised key lists `notAfter`: nothing it signs after that moment counts.
  if (key.notAfter && Date.parse(seal.t) > Date.parse(key.notAfter)) return { status: 'altered', message: 'This seal says it was made after its signing key was withdrawn.', seal };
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

// Opens the PDF with pdf-lib just to read its structure, and works out where a new update must start.
async function prepareUpdate(pdfBytes, PDFLib) {
  let doc;
  try { doc = await PDFLib.PDFDocument.load(pdfBytes, { updateMetadata: false, throwOnInvalidObject: false }); }
  catch { throw new Error('This PDF is encrypted or could not be read, so it cannot be changed.'); }
  const ctx = doc.context;
  const root = ctx.trailerInfo.Root;
  if (!root) throw new Error('This PDF has no catalog.');
  const prev = lastStartXref(pdfBytes);
  const useStream = new TextDecoder('latin1').decode(pdfBytes.subarray(prev, prev + 4)) !== 'xref';
  // New objects must not reuse a number the file already uses, including the old cross reference
  // stream's own number, which pdf-lib does not list. /Size is one more than the highest in use.
  const latin = new TextDecoder('latin1');
  const sizes = [...(latin.decode(pdfBytes.subarray(Math.max(0, pdfBytes.length - 4096))) + latin.decode(pdfBytes.subarray(prev, prev + 2048))).matchAll(/\/Size\s+(\d+)/g)].map((m) => Number(m[1]));
  return { doc, ctx, root, prev, useStream, nextNum: Math.max(ctx.largestObjectNumber + 1, ...sizes) };
}

// Appends changed and new objects as an incremental update, with a cross reference table or stream to
// match the file. items: [{ num, gen, body }] where body is the whole object text from "N G obj" to
// "endobj" (a string, or bytes when it holds a stream). Returns the new file and where each object starts.
function writeUpdate(pdfBytes, st, items) {
  const { ctx, root, prev, useStream, nextNum } = st;
  const parts = [];
  let offset = pdfBytes.length;
  const push = (x) => { const b = typeof x === 'string' ? latin1(x) : x; parts.push(b); offset += b.length; };
  if (pdfBytes[pdfBytes.length - 1] !== 10 && pdfBytes[pdfBytes.length - 1] !== 13) push('\n');
  const sorted = items.slice().sort((x, y) => x.num - y.num);
  const at = new Map();
  for (const it of sorted) { at.set(it.num, { off: offset, gen: it.gen || 0 }); push(it.body); }
  const groups = [];
  for (const it of sorted) { const g = groups[groups.length - 1]; if (g && g.first + g.n === it.num) g.n += 1; else groups.push({ first: it.num, n: 1 }); }
  const top = sorted[sorted.length - 1].num;
  const extra = (ctx.trailerInfo.Info ? ` /Info ${ctx.trailerInfo.Info.toString()}` : '') + (ctx.trailerInfo.ID ? ` /ID ${ctx.trailerInfo.ID.toString()}` : '');
  const xrefOff = offset;
  if (!useStream) {
    let x = 'xref\n';
    for (const g of groups) {
      x += `${g.first} ${g.n}\n`;
      for (let i = 0; i < g.n; i++) { const e = at.get(g.first + i); x += `${pad(e.off, 10)} ${pad(e.gen, 5)} n \n`; }
    }
    push(x + `trailer\n<< /Size ${Math.max(top + 1, nextNum)} /Root ${root.toString()} /Prev ${prev}${extra} >>\nstartxref\n${xrefOff}\n%%EOF\n`);
  } else {
    const xrefNum = Math.max(top + 1, nextNum);
    const row = (off, gen) => [1, (off >>> 24) & 255, (off >>> 16) & 255, (off >>> 8) & 255, off & 255, (gen >>> 8) & 255, gen & 255];
    const rows = [];
    for (const it of sorted) { const e = at.get(it.num); rows.push(...row(e.off, e.gen)); }
    rows.push(...row(xrefOff, 0));
    const idx = [...groups.map((g) => `${g.first} ${g.n}`), `${xrefNum} 1`].join(' ');
    const data = Uint8Array.from(rows);
    push(`${xrefNum} 0 obj\n<< /Type /XRef /Size ${xrefNum + 1} /W [1 4 2] /Index [${idx}] /Root ${root.toString()} /Prev ${prev}${extra} /Length ${data.length} >>\nstream\n`);
    push(data);
    push(`\nendstream\nendobj\nstartxref\n${xrefOff}\n%%EOF\n`);
  }
  const out = new Uint8Array(offset);
  out.set(pdfBytes, 0);
  let p = pdfBytes.length;
  for (const x of parts) { out.set(x, p); p += x.length; }
  return { bytes: out, at };
}

const objBody = (ref, obj) => `${ref.objectNumber} ${ref.generationNumber} obj\n${obj.toString()}\nendobj\n`;

export async function embedFile(pdfBytes, seal, PDFLib) {
  if (!validSealShape(seal) || seal.k !== 'file' || seal.v === VERSION) throw new Error('Not a file seal.');
  const token = b64u(enc.encode(JSON.stringify({ seal: seal.v === VERSION_JWS ? seal.jws : seal, len: pdfBytes.length, ...(seal.pq ? { pq: seal.pq } : {}) })));
  return embedFileToken(pdfBytes, token, PDFLib);
}

// The same, from a finished token. A checker uses it to rebuild exactly what a genuine seal adds to the original bytes.
export async function embedFileToken(pdfBytes, token, PDFLib) {
  const { PDFName, PDFRef } = PDFLib;
  const st = await prepareUpdate(pdfBytes, PDFLib);
  const sealNum = st.nextNum;
  st.doc.catalog.set(PDFName.of('ExtrafemiSeal'), PDFRef.of(sealNum, 0));
  const content = FILE_MARK + token + '\n';
  return writeUpdate(pdfBytes, st, [
    { num: sealNum, gen: 0, body: `${sealNum} 0 obj\n<< /Type /ExtrafemiSeal /Length ${content.length} >>\nstream\n${content}endstream\nendobj\n` },
    { num: st.root.objectNumber, gen: st.root.generationNumber, body: objBody(st.root, st.doc.catalog) },
  ]).bytes;
}

// ---- document time stamps (PAdES, ETSI EN 319 142; PDF 2.0 ISO 32000 2 12.8.5) ----
// A document time stamp is a PDF signature of type /DocTimeStamp whose value is an RFC 3161 time stamp
// token over the file's bytes (everything except the token's own slot). Readers such as Acrobat show it
// in the signature panel, and it proves the whole file, seal included, existed at that time. It needs
// no certificate of ours: the time stamping authority's signature is what readers check.
//
// stamp(digest32) must return an RFC 3161 TimeStampResp for that SHA 256 digest (from a time stamping
// authority, directly or through the seal service's /v1/timestamp).

const DER = (b, at) => {
  let len = b[at + 1], hdr = 2;
  if (len & 0x80) { const n = len & 0x7f; len = 0; for (let i = 0; i < n; i++) len = (len << 8) | b[at + 2 + i]; hdr = 2 + n; }
  return { tag: b[at], start: at + hdr, end: at + hdr + len };
};
// The TimeStampToken inside a TimeStampResp: the second element of the outer SEQUENCE.
export function tokenFromResponse(resp) {
  const top = DER(resp, 0);
  const status = DER(resp, top.start);
  const code = DER(resp, status.start);
  if (resp[code.start] > 1) throw new Error('The time stamping authority refused the request.');
  const tok = DER(resp, status.end);
  return resp.subarray(status.end, tok.end);
}

const TSTINFO = [0x06, 0x0b, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x04];
// What a token says: when, and which digest. Reading, not validating the authority's signature.
export function readToken(tok) {
  try {
    let at = -1;
    outer: for (let i = 0; i < tok.length - TSTINFO.length; i++) { for (let j = 0; j < TSTINFO.length; j++) if (tok[i + j] !== TSTINFO[j]) continue outer; at = i; break; }
    if (at < 0) return null;
    const ex = DER(tok, at + TSTINFO.length);
    const oct = DER(tok, ex.start);
    const info = DER(tok, oct.start);
    let q = info.start;
    q = DER(tok, q).end;                       // version
    q = DER(tok, q).end;                       // policy
    const imprint = DER(tok, q); q = imprint.end;
    const alg = DER(tok, imprint.start);
    const dig = DER(tok, alg.end);
    q = DER(tok, q).end;                       // serial
    const gen = DER(tok, q);
    const t = new TextDecoder().decode(tok.subarray(gen.start, gen.end));
    const m = /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)/.exec(t);
    return { digest: [...tok.subarray(dig.start, dig.end)].map((x) => x.toString(16).padStart(2, '0')).join(''), genTime: m ? `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}Z` : t };
  } catch { return null; }
}

// Builds the time stamp update with an empty slot and the byte range filled in. A checker rebuilds it the same way.
export async function buildStampUpdate(pdfBytes, { PDFLib, slot = 12288 }) {
  const { PDFName, PDFRef, PDFArray, PDFDict, PDFNumber } = PDFLib;
  const st = await prepareUpdate(pdfBytes, PDFLib);
  const { doc, ctx } = st;
  const sigNum = st.nextNum, fieldNum = st.nextNum + 1;
  const sigRef = PDFRef.of(sigNum, 0), fieldRef = PDFRef.of(fieldNum, 0);
  const page = doc.getPage(0);
  const changed = new Map();
  const touch = (ref, obj) => changed.set(ref.objectNumber, { ref, obj });
  // Adds fieldRef to an array that is direct in `owner` under `key`, or indirect, or missing.
  // `owner` holds the key; `holderRef`/`holder` is the indirect object that has to be rewritten when the
  // change lands inside it (the owner itself, or the catalog when the owner is a direct dictionary in it).
  const addTo = (owner, holderRef, holder, key) => {
    const raw = owner.get(PDFName.of(key));
    if (raw === undefined) { owner.set(PDFName.of(key), ctx.obj([fieldRef])); touch(holderRef, holder); }
    else if (raw instanceof PDFRef) { const arr = ctx.lookup(raw, PDFArray); arr.push(fieldRef); touch(raw, arr); }
    else { raw.push(fieldRef); touch(holderRef, holder); }
  };
  // the page
  addTo(page.node, page.ref, page.node, 'Annots');
  // the form
  const catalog = doc.catalog, rootRef = st.root;
  const rawAcro = catalog.get(PDFName.of('AcroForm'));
  let acro, holderRef, holder;
  if (rawAcro === undefined) { acro = ctx.obj({ Fields: [] }); catalog.set(PDFName.of('AcroForm'), acro); holderRef = rootRef; holder = catalog; }
  else if (rawAcro instanceof PDFRef) { acro = ctx.lookup(rawAcro, PDFDict); holderRef = rawAcro; holder = acro; }
  else { acro = rawAcro; holderRef = rootRef; holder = catalog; }
  touch(holderRef, holder);
  addTo(acro, holderRef, holder, 'Fields');
  const flags = acro.get(PDFName.of('SigFlags'));
  acro.set(PDFName.of('SigFlags'), PDFNumber.of((flags && flags.asNumber ? flags.asNumber() : 0) | 3));

  const ZERO = '0'.repeat(slot * 2);
  const sigBody = `${sigNum} 0 obj\n<< /Type /DocTimeStamp /Filter /Adobe.PPKLite /SubFilter /ETSI.RFC3161 /ByteRange [0 0000000000 0000000000 0000000000] /Contents <${ZERO}> >>\nendobj\n`;
  const fieldBody = `${fieldNum} 0 obj\n<< /Type /Annot /Subtype /Widget /FT /Sig /Rect [0 0 0 0] /V ${sigNum} 0 R /T (DocTimeStamp${sigNum}) /F 132 /P ${page.ref.objectNumber} ${page.ref.generationNumber} R >>\nendobj\n`;
  const items = [{ num: sigNum, gen: 0, body: sigBody }, { num: fieldNum, gen: 0, body: fieldBody }];
  for (const { ref, obj } of changed.values()) items.push({ num: ref.objectNumber, gen: ref.generationNumber, body: objBody(ref, obj) });
  const { bytes, at } = writeUpdate(pdfBytes, st, items);

  // find the slot, fix the byte range, hash, ask for the time stamp, fill the slot
  const text = new TextDecoder('latin1').decode(bytes.subarray(at.get(sigNum).off));
  const cAt = at.get(sigNum).off + text.indexOf('/Contents <') + '/Contents '.length;   // the "<"
  const after = cAt + 1 + slot * 2 + 1;                                                    // just past ">"
  const br = [0, cAt, after, bytes.length - after];
  const brAt = at.get(sigNum).off + text.indexOf('/ByteRange [0 ') + '/ByteRange [0 '.length;
  bytes.set(latin1(`${pad(br[1], 10)} ${pad(br[2], 10)} ${pad(br[3], 10)}`), brAt);
  return { bytes, cAt, after, br };
}

export async function addDocTimeStamp(pdfBytes, { stamp, PDFLib, slot = 12288 }) {
  const { bytes, cAt, br } = await buildStampUpdate(pdfBytes, { PDFLib, slot });
  const signed = new Uint8Array(br[1] + br[3]);
  signed.set(bytes.subarray(0, br[1]), 0); signed.set(bytes.subarray(br[2]), br[1]);
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', signed));
  const token = tokenFromResponse(new Uint8Array(await stamp(digest)));
  const info = readToken(token);
  if (!info || info.digest !== [...digest].map((x) => x.toString(16).padStart(2, '0')).join('')) throw new Error('The time stamp is not about this document.');
  const hex = [...token].map((x) => x.toString(16).padStart(2, '0')).join('').toUpperCase();
  if (hex.length > slot * 2) throw new Error('The time stamp is larger than the space reserved for it.');
  bytes.set(latin1(hex + '0'.repeat(slot * 2 - hex.length)), cAt + 1);
  return bytes;
}

// The document time stamps in a PDF: when, and whether each still matches the bytes it covers.
// (Matches means the token is about these bytes. The authority's own signature is checked by a PDF reader or `openssl ts -verify`.)
export async function readDocTimeStamps(bytes) {
  const text = new TextDecoder('latin1').decode(bytes);
  const out = [];
  for (const m of text.matchAll(/\/SubFilter\s*\/ETSI\.RFC3161/g)) {
    const from = text.lastIndexOf('<<', m.index), to = text.indexOf('endobj', m.index);
    const dict = text.slice(from, to);
    const br = /\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/.exec(dict);
    const ct = /\/Contents\s*<([0-9A-Fa-f]+)>/.exec(dict);
    if (!br || !ct) continue;
    const [a, b, c, d] = br.slice(1).map(Number);
    if (a !== 0 || b + 0 > bytes.length || c + d !== bytes.length) { out.push({ ok: false, reason: 'range' }); continue; }
    const tok = Uint8Array.from(ct[1].match(/../g), (h) => parseInt(h, 16));
    const info = readToken(tok);
    const covered = new Uint8Array(b + d);
    covered.set(bytes.subarray(0, b), 0); covered.set(bytes.subarray(c, c + d), b);
    const h = [...new Uint8Array(await crypto.subtle.digest('SHA-256', covered))].map((x) => x.toString(16).padStart(2, '0')).join('');
    out.push({ ok: !!info && info.digest === h, genTime: info ? info.genTime : null, coversWholeFile: c + d === bytes.length });
  }
  return out;
}

// ---- other file types: append a seal after the original bytes ----
// The same idea as the PDF update, for any format whose readers ignore or allow extra bytes at the end.
//   ZIP containers (Word, Excel, PowerPoint, OpenDocument, EPUB, JAR, plain zip): a new entry and a new central directory
//   PNG, JPEG, GIF: bytes after the image's end marker, which decoders ignore
//   MP4, MOV, HEIC, AVIF (ISO base media): a trailing "uuid" box, which readers skip
// The seal's hash covers the whole original file, so any change to it is caught. Messaging apps and some
// tools re-encode images and videos and drop the seal; keep the sidecar certificate for those (see makeSidecar).
const CRC = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
const crc32 = (b) => { let c = 0xffffffff; for (let i = 0; i < b.length; i++) c = CRC[(c ^ b[i]) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
const le16 = (n) => [n & 255, (n >>> 8) & 255];
const le32 = (n) => [n & 255, (n >>> 8) & 255, (n >>> 16) & 255, (n >>> 24) & 255];
const ascii = (b, at, n) => String.fromCharCode(...b.subarray(at, at + n));

// What kind of file this is, by its first bytes. Returns 'pdf', 'zip', 'png', 'jpeg', 'gif', 'isobmff' or null.
export function sniff(b) {
  if (b.length < 12) return null;
  if (ascii(b, 0, 5) === '%PDF-') return 'pdf';
  if (b[0] === 0x50 && b[1] === 0x4b && (b[2] === 3 || b[2] === 5)) return 'zip';
  if (b[0] === 0x89 && ascii(b, 1, 3) === 'PNG') return 'png';
  if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'jpeg';
  if (ascii(b, 0, 4) === 'GIF8') return 'gif';
  if (ascii(b, 4, 4) === 'ftyp') return 'isobmff';
  return null;
}

function embedZip(bytes, line) {
  // find the end of central directory record
  let eocd = -1;
  for (let i = bytes.length - 22; i >= Math.max(0, bytes.length - 22 - 65535); i--) if (bytes[i] === 0x50 && bytes[i + 1] === 0x4b && bytes[i + 2] === 5 && bytes[i + 3] === 6) { eocd = i; break; }
  if (eocd < 0) throw new Error('This ZIP file has no central directory, so it cannot be sealed.');
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const count = dv.getUint16(eocd + 10, true), cdSize = dv.getUint32(eocd + 12, true), cdOff = dv.getUint32(eocd + 16, true);
  if (count === 0xffff || cdSize === 0xffffffff || cdOff === 0xffffffff) throw new Error('This ZIP uses the ZIP64 format, which cannot be sealed yet.');
  if (cdOff + cdSize > eocd) throw new Error('This ZIP file is damaged, so it cannot be sealed.');
  const oldCd = bytes.subarray(cdOff, cdOff + cdSize);
  // the new entry: stored, named so it sits with Office's own custom parts, wrapped in XML so Office reads it as one
  const name = latin1('customXml/extrafemi-seal.xml');
  const data = latin1(`<?xml version="1.0" encoding="UTF-8"?><seal xmlns="https://seal.extrafemi.com/ns/1.0/">${line.trim()}</seal>`);
  const crc = crc32(data);
  const local = Uint8Array.from([0x50, 0x4b, 3, 4, ...le16(20), ...le16(0), ...le16(0), ...le16(0), ...le16(0x21), ...le32(crc), ...le32(data.length), ...le32(data.length), ...le16(name.length), ...le16(0), ...name, ...data]);
  const cdEntry = Uint8Array.from([0x50, 0x4b, 1, 2, ...le16(20), ...le16(20), ...le16(0), ...le16(0), ...le16(0), ...le16(0x21), ...le32(crc), ...le32(data.length), ...le32(data.length), ...le16(name.length), ...le16(0), ...le16(0), ...le16(0), ...le16(0), ...le32(0), ...le32(bytes.length), ...name]);
  const newCdOff = bytes.length + local.length;
  const end = Uint8Array.from([0x50, 0x4b, 5, 6, ...le16(0), ...le16(0), ...le16(count + 1), ...le16(count + 1), ...le32(oldCd.length + cdEntry.length), ...le32(newCdOff), ...le16(0)]);
  const out = new Uint8Array(bytes.length + local.length + oldCd.length + cdEntry.length + end.length);
  let p = 0; for (const part of [bytes, local, oldCd, cdEntry, end]) { out.set(part, p); p += part.length; }
  return out;
}

function embedIso(bytes, line) {
  const payload = latin1(line);
  const size = 8 + 16 + payload.length;
  const box = Uint8Array.from([(size >>> 24) & 255, (size >>> 16) & 255, (size >>> 8) & 255, size & 255, ...latin1('uuid'), ...latin1('ExtrafemiSeal-v2'), ...payload]);
  const out = new Uint8Array(bytes.length + box.length); out.set(bytes); out.set(box, bytes.length);
  return out;
}

// Seals any supported file in place (as a new, longer file). Throws for types that cannot carry a seal inside: use a sidecar.
export async function embedAny(bytes, seal, PDFLib) {
  if (!validSealShape(seal) || seal.k !== 'file' || seal.v === VERSION) throw new Error('Not a file seal.');
  const kind = sniff(bytes);
  if (kind === 'pdf') return embedFile(bytes, seal, PDFLib);
  if (!kind) throw new Error('This file type cannot carry a seal inside it. Use the sidecar certificate instead.');
  const token = b64u(enc.encode(JSON.stringify({ seal: seal.v === VERSION_JWS ? seal.jws : seal, len: bytes.length, ...(seal.pq ? { pq: seal.pq } : {}) })));
  const line = FILE_MARK + token + '\n';
  if (kind === 'zip') return embedZip(bytes, line);
  if (kind === 'isobmff') return embedIso(bytes, line);
  const tail = latin1('\n' + line);
  const out = new Uint8Array(bytes.length + tail.length); out.set(bytes); out.set(tail, bytes.length);
  return out;
}

// ---- sidecar certificates: for files that cannot carry a seal, or whose seal may be stripped ----
export function makeSidecar(seal, name, size) {
  return { type: 'extrafemi-seal-sidecar', version: 1, file: String(name), size, seal: seal.jws, ...(seal.pq ? { pq: seal.pq } : {}), verify: `https://seal.extrafemi.com/v/${seal.id}` };
}

// Checks a file against its sidecar certificate. Same result shape as scan().
export async function scanSidecar(bytes, sidecar, { keys, lookup, policy }) {
  if (!sidecar || sidecar.type !== 'extrafemi-seal-sidecar' || typeof sidecar.seal !== 'string') return { status: 'unreadable', message: 'That is not a seal certificate.' };
  const r = await resolveSeal({ v: VERSION_JWS, jws: sidecar.seal }, keys);
  if (r.status) return r;
  const { seal } = r;
  if (seal.k !== 'file') return { status: 'altered', message: 'This certificate is not for a single file.', seal };
  const checks = { signature: r.ok, content: null, registry: 'unchecked' };
  if (!checks.signature) return { status: 'altered', message: 'The signature does not match. The certificate was changed or forged.', seal, checks };
  checks.content = (await sha256Hex(bytes)) === seal.h;
  if (!checks.content) return { status: 'altered', message: 'This file is not the one the certificate was made for. It was changed, or it is a different file.', seal, checks };
  return finish(seal, checks, lookup, '', { keys, pq: typeof sidecar.pq === 'string' ? sidecar.pq : undefined, policy });
}

// Finds the file seal appended to a PDF, or null.
export function readFileSeal(bytes) {
  const text = new TextDecoder('latin1').decode(bytes);
  const at = text.lastIndexOf(FILE_MARK);
  if (at < 0) return null;
  const m = /^[A-Za-z0-9_-]+/.exec(text.slice(at + FILE_MARK.length, at + FILE_MARK.length + 400000));
  if (!m) return null;
  try {
    const { seal, len, pq } = JSON.parse(dec.decode(unb64u(m[0])));
    return { seal, len, pq: typeof pq === 'string' ? pq : undefined, token: m[0], at };
  } catch { return { seal: null, len: 0, token: m[0], at }; }
}

// Does the file end exactly as the seal left it? Everything after the sealed bytes has to be what a genuine seal
// (and, for a PDF, its document time stamp) adds, byte for byte. The scanner rebuilds that tail from the sealed bytes
// and compares. A later edit, signature, annotation or form field is a change in what the file shows, so it is not
// "the issued copy" even though the sealed original is still inside it.
const sameBytes = (a, b) => { if (a.length !== b.length) return false; for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false; return true; };

async function endsAsIssued(bytes, found, PDFLib) {
  const { len, token } = found;
  const orig = bytes.subarray(0, len);
  const kind = sniff(orig);
  const line = FILE_MARK + token + '\n';
  try {
    if (kind === 'pdf') {
      if (!PDFLib) return { ok: false, why: 'A PDF library is needed to check the end of this file.' };
      const sealed = await embedFileToken(orig, token, PDFLib);
      if (bytes.length < sealed.length || !sameBytes(sealed, bytes.subarray(0, sealed.length))) return { ok: false };
      if (bytes.length === sealed.length) return { ok: true, stamped: false };
      // one more update is allowed: the document time stamp. Its slot is filled by the authority, so compare around it.
      const rest = new TextDecoder('latin1').decode(bytes.subarray(sealed.length));
      const m = /\/Contents <([0-9A-Fa-f]+)>/.exec(rest);
      if (!m) return { ok: false };
      const built = await buildStampUpdate(sealed, { PDFLib, slot: m[1].length / 2 });
      const { cAt, after } = built;
      const e = built.bytes;
      const okShape = e.length === bytes.length && sameBytes(e.subarray(0, cAt + 1), bytes.subarray(0, cAt + 1)) && sameBytes(e.subarray(after - 1), bytes.subarray(after - 1));
      return { ok: okShape, stamped: okShape };
    }
    if (kind === 'zip') return { ok: sameBytes(embedZip(orig, line), bytes) };
    if (kind === 'isobmff') return { ok: sameBytes(embedIso(orig, line), bytes) };
    if (kind) return { ok: sameBytes(Uint8Array.from([...orig, ...latin1('\n' + line)]), bytes) };
  } catch { /* cannot be rebuilt: not as issued */ }
  return { ok: false };
}

async function scanFileSeal(bytes, found, { keys, lookup, policy, PDFLib }) {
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
  const tail = await endsAsIssued(bytes, found, PDFLib);
  const stamps = tail.ok ? await readDocTimeStamps(bytes) : [];
  const stampNote = stamps.length ? (stamps.every((x) => x.ok) ? ` It also carries a document time stamp from ${stamps[0].genTime}.` : ' It carries a document time stamp that does not match the file.') : '';
  const res = await finish(seal, checks, lookup, stampNote, { keys, pq: found.pq, policy });
  // A revoked or mismatched seal keeps its own verdict. A genuine seal on a file that was added to is not "genuine".
  if (!tail.ok && (res.status === 'genuine' || res.status === 'classical-only')) return { status: 'added', message: 'The sealed original is inside this file and unchanged, but the file has been added to or re-saved since it was sealed. Anything added can change what a page shows, so this is not the copy that was issued. Compare it with the copy you were sent, or ask the sender for it.' + (checks.registry === 'unregistered' ? ' The registry has no record of the seal either.' : checks.registry === 'unchecked' ? ' The registry could not be reached.' : ''), seal: res.seal, checks, record: res.record };
  return stamps.length ? { ...res, timestamps: stamps } : res;
}

// Post quantum signature: valid, absent, invalid or unknown-key. Loaded only when a seal carries one (the module is bundled apart).
async function assessPq(seal, ctx) {
  if (!ctx || !ctx.pq) return 'absent';
  let m;
  try { m = await import('./pq.js'); } catch { return 'unchecked'; }
  return m.assessSealPq(seal.jws, ctx.pq, ctx.keys).state;
}

async function finish(seal, checks, lookup, extraNote = '', ctx = null) {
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
  checks.pq = await assessPq(seal, ctx);
  if (checks.pq === 'invalid') return { status: 'altered', message: 'The post quantum signature does not match. The seal was changed or forged.', seal, checks, record: checks.record };
  // The break date rule. If the keys document declares a date after which the classical signature alone is no longer trusted,
  // a seal needs either a valid post quantum signature or proof it was logged and anchored (by hashes, which a break of the
  // signature algorithms does not touch) before that date. A forger cannot go back and put an entry into an anchored log.
  const until = ctx && ctx.policy && ctx.policy.classicalTrustedUntil ? Date.parse(ctx.policy.classicalTrustedUntil) : null;
  if (until && checks.pq !== 'valid') {
    const a = checks.record && checks.record.anchored;
    const before = !!(a && Number.isFinite(Date.parse(a.at)) && Date.parse(a.at) < until);
    checks.anchoredBeforeBreak = before;
    if (!before) return { status: 'classical-only', message: 'This seal is signed only with an algorithm that may now be breakable, and there is no proof it was logged before ' + new Date(until).toISOString().slice(0, 10) + '. Treat it as unverified.', seal, checks, record: checks.record };
  }
  const note = checks.registry === 'unregistered' ? ' The registry has no record of it, so treat it with care.' : checks.registry === 'unchecked' ? ' The registry could not be reached.' : '';
  const pqNote = checks.pq === 'valid' ? ' It also carries a valid post quantum signature.' : '';
  return { status: 'genuine', message: 'The seal is genuine and the sealed content is unchanged.' + extraNote + pqNote + note, seal, checks, record: checks.record };
}

// ---- scanning ----
// keys: [{ kid, jwk }] the published public keys. lookup(p, id) -> {registered, h, revoked} | null.
// status: genuine | added | altered | revoked | unknown-key | classical-only | no-seal | unreadable
// (added: the sealed original is intact, but the file was added to after it was sealed, so it is not the issued copy)
export async function scan(pdfBytes, { PDFLib, keys, lookup, policy }) {
  const filed = readFileSeal(pdfBytes);
  if (filed) return scanFileSeal(pdfBytes, filed, { keys, lookup, policy, PDFLib });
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
  return finish(seal, checks, lookup, '', { keys, pq: typeof (got.seal && got.seal.pq) === 'string' ? got.seal.pq : undefined, policy });
}
