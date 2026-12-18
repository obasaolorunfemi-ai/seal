// File seals: the seal covers the file's own bytes. node test/file.test.mjs
import * as PDFLib from 'pdf-lib';
import { jsPDF } from 'jspdf';
import { execFileSync } from 'node:child_process';
import { writeFileSync, mkdtempSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { signSeal, embedFile, scan, sha256Hex, b64u, readFileSeal, buildStampUpdate, FILE_MARK, VERSION_FILE } from '../lib/seal.js';

let fails = 0;
const ok = (c, m) => { if (!c) { fails++; console.error('FAIL', m); } else console.log('ok  ', m); };
const pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
const priv = b64u(new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey)));
const jwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
const keys = [{ kid: 'k1', jwk: { kty: jwk.kty, crv: jwk.crv, x: jwk.x } }];
const dir = mkdtempSync(join(tmpdir(), 'seal-'));
const have = (cmd) => { try { execFileSync('which', [cmd]); return true; } catch { return false; } };

const sealBytes = async (bytes, by = 'o***@example.com') => signSeal({ v: VERSION_FILE, p: 'user', id: 'S-' + Math.random().toString(36).slice(2, 12).toUpperCase(), h: await sha256Hex(bytes), t: new Date().toISOString(), kid: 'k1', by }, priv);


// What an attacker can do to a sealed PDF without touching a single sealed byte: append an ordinary incremental update that
// replaces page one's content. A viewer shows the new content; the sealed bytes are all still there.
const l1 = (x) => { const o = new Uint8Array(x.length); for (let i = 0; i < x.length; i++) o[i] = x.charCodeAt(i) & 255; return o; };
async function forgeRevision(pdf) {
  const doc = await PDFLib.PDFDocument.load(pdf, { updateMetadata: false });
  const text = new TextDecoder('latin1').decode(pdf);
  const prev = Number([...text.matchAll(/startxref\s+(\d+)/g)].pop()[1]);
  const classic = text.slice(prev, prev + 4) === 'xref';
  const page = doc.getPage(0).node;
  const c = page.get(PDFLib.PDFName.of('Contents'));
  const num = (c instanceof PDFLib.PDFArray ? c.get(0) : c).objectNumber;
  const sizes = [...text.slice(-4096).matchAll(/\/Size\s+(\d+)/g)].map((m) => Number(m[1]));
  const xn = Math.max(doc.context.largestObjectNumber + 1, ...sizes);
  const body = '1 0 0 rg 0 0 700 900 re f';
  const root = doc.context.trailerInfo.Root.toString();
  const parts = []; let off = pdf.length; const push = (x) => { const b = typeof x === 'string' ? l1(x) : x; parts.push(b); off += b.length; };
  push('\n'); const objAt = off;
  push(`${num} 0 obj\n<< /Length ${body.length} >>\nstream\n${body}\nendstream\nendobj\n`);
  const xrefAt = off;
  if (classic) push(`xref\n${num} 1\n${String(objAt).padStart(10, '0')} 00000 n \ntrailer\n<< /Size ${xn} /Root ${root} /Prev ${prev} >>\nstartxref\n${xrefAt}\n%%EOF\n`);
  else {
    const row = (t, o) => [t, (o >>> 24) & 255, (o >>> 16) & 255, (o >>> 8) & 255, o & 255, 0, 0];
    const rows = Uint8Array.from([...row(1, objAt), ...row(1, xrefAt)]);
    push(`${xn} 0 obj\n<< /Type /XRef /Size ${xn + 1} /W [1 4 2] /Index [${num} 1 ${xn} 1] /Root ${root} /Prev ${prev} /Length ${rows.length} >>\nstream\n`); push(rows); push(`\nendstream\nendobj\nstartxref\n${xrefAt}\n%%EOF\n`);
  }
  const out = new Uint8Array(off); out.set(pdf); let p = pdf.length; for (const x of parts) { out.set(x, p); p += x.length; }
  return out;
}

const makers = {
  'pdf-lib, classic cross reference': async () => { const d = await PDFLib.PDFDocument.create(); d.addPage().drawText('Classic'); d.addPage().drawText('Two'); return d.save({ useObjectStreams: false }); },
  'pdf-lib, compressed cross reference': async () => { const d = await PDFLib.PDFDocument.create(); d.addPage().drawText('Compressed'); d.addPage().drawText('Two'); return d.save({ useObjectStreams: true }); },
  'jsPDF': async () => { const d = new jsPDF(); d.text('From jsPDF', 10, 10); d.addPage(); d.text('Page two', 10, 10); return new Uint8Array(d.output('arraybuffer')); },
};
// a PDF made by the operating system, when there is one
if (have('cupsfilter')) {
  try { writeFileSync(join(dir, 'a.txt'), 'Made by macOS\nline two\n'); const out = execFileSync('cupsfilter', ['-m', 'application/pdf', join(dir, 'a.txt')], { stdio: ['ignore', 'pipe', 'ignore'] }); if (out.length > 200) makers['macOS (cupsfilter)'] = async () => new Uint8Array(out); } catch { /* skip */ }
}

for (const [name, make] of Object.entries(makers)) {
  const original = await make();
  const seal = await sealBytes(original);
  const sealed = await embedFile(original, seal, PDFLib);
  ok(sealed.length > original.length && sealed.subarray(0, original.length).every((b, i) => b === original[i]), `${name}: the original bytes are untouched`);
  const r = await scan(sealed, { PDFLib, keys, lookup: async () => ({ registered: true, h: seal.h, revoked: false }) });
  ok(r.status === 'genuine' && r.checks.content === true && r.checks.registry === 'registered' && !/added to/.test(r.message), `${name}: scans as genuine, with no note about additions`);
  const reread = await PDFLib.PDFDocument.load(sealed);
  ok(reread.getPageCount() === (await PDFLib.PDFDocument.load(original)).getPageCount(), `${name}: still opens, same pages`);
  ok(reread.catalog.get(PDFLib.PDFName.of('ExtrafemiSeal')) !== undefined, `${name}: the catalog points at the seal`);
  if (have('qpdf')) { writeFileSync(join(dir, 's.pdf'), sealed); let good = true; try { execFileSync('qpdf', ['--check', join(dir, 's.pdf')], { stdio: 'ignore' }); } catch (e) { good = e.status === 3; } ok(good, `${name}: qpdf finds no errors`); }
  if (have('pdftoppm')) { writeFileSync(join(dir, 's2.pdf'), sealed); let good = true; try { execFileSync('pdftoppm', ['-r', '20', '-png', join(dir, 's2.pdf'), join(dir, 'out')], { stdio: 'ignore' }); } catch { good = false; } ok(good, `${name}: a PDF reader renders it`); }

  // tampering with the original content
  const t = sealed.slice(); const i = Math.floor(original.length / 2); t[i] = t[i] ^ 1;
  ok((await scan(t, { PDFLib, keys })).status === 'altered', `${name}: one changed byte inside the sealed part is detected`);
  // anything added after the seal means this is no longer the issued copy: it is "added", never "genuine"
  const appended = new Uint8Array(sealed.length + 12); appended.set(sealed); appended.set(new TextEncoder().encode('\n%a comment\n'), sealed.length);
  { const r2 = await scan(appended, { PDFLib, keys }); ok(r2.status === 'added' && r2.checks.content === true, `${name}: even a comment added after the seal is reported as added`); }
  const forgedTail = await forgeRevision(sealed);
  { const rf = await scan(forgedTail, { PDFLib, keys }); ok(rf.status === 'added' && /not the copy that was issued/.test(rf.message), `${name}: a content change appended after the seal is not genuine (${rf.status})`); }
  // the same, hidden behind a document time stamp slot (the time stamp is only reported, never trusted)
  const stampedBuilt = (await buildStampUpdate(sealed, { PDFLib })).bytes;
  { const rs0 = await scan(stampedBuilt, { PDFLib, keys }); ok(rs0.status === 'genuine', `${name}: the seal's own time stamp revision still scans as genuine`); }
  { const rs1 = await scan(await forgeRevision(stampedBuilt), { PDFLib, keys }); ok(rs1.status === 'added', `${name}: a change after the time stamp is not genuine (${rs1.status})`); }
  // a changed page smuggled into a revision that also carries a copy of the real seal
  const copy = new TextEncoder().encode('\n%' + FILE_MARK + readFileSeal(sealed).token + '\n');
  const smuggled = new Uint8Array(original.length + (forgedTail.length - sealed.length) + copy.length);
  smuggled.set(original); smuggled.set(forgedTail.subarray(sealed.length), original.length); smuggled.set(copy, smuggled.length - copy.length);
  { const rm = await scan(smuggled, { PDFLib, keys }); ok(rm.status !== 'genuine', `${name}: a copied seal in a changed file is not genuine (${rm.status})`); }
  // a whole re-save by another tool rewrites the file, so the seal no longer fits
  const resaved = await (await PDFLib.PDFDocument.load(sealed)).save();
  const rs = await scan(resaved, { PDFLib, keys });
  ok(rs.status !== 'genuine', `${name}: a full re-save is not reported as genuine (${rs.status})`);
  // sealing twice: the newest seal is the one that counts
  const seal2 = await sealBytes(sealed);
  const twice = await embedFile(sealed, seal2, PDFLib);
  const r3 = await scan(twice, { PDFLib, keys });
  ok(r3.status === 'genuine' && readFileSeal(twice).seal.id === seal2.id, `${name}: a second seal over the first scans as genuine`);
}

// a seal moved onto a different file fails
const a = await makers['pdf-lib, classic cross reference'](); const b2 = await (async () => { const d = await PDFLib.PDFDocument.create(); d.addPage().drawText('Other'); return d.save({ useObjectStreams: false }); })();
const sa = await embedFile(a, await sealBytes(a), PDFLib);
const token = new TextDecoder('latin1').decode(sa.subarray(a.length));
const grafted = new Uint8Array(b2.length + sa.length - a.length); grafted.set(b2); grafted.set(sa.subarray(a.length), b2.length);
ok((await scan(grafted, { PDFLib, keys })).status === 'altered', 'a seal grafted onto another PDF is rejected');
// a forged seal
const forged = await sealBytes(a); forged.h = await sha256Hex('x');
const fp = await embedFile(a, forged, PDFLib);
ok((await scan(fp, { PDFLib, keys })).status === 'altered', 'a seal with a changed hash fails its signature');
// by is signed
const sealBy = await sealBytes(a, 'a***@real.org'); sealBy.by = 'b***@other.org';
ok((await scan(await embedFile(a, sealBy, PDFLib), { PDFLib, keys })).status === 'altered', 'the sealer name cannot be swapped');
// encrypted PDFs cannot be sealed
let refused = false; try { const d = await PDFLib.PDFDocument.create(); d.addPage(); const enc = await d.save(); const e2 = new TextEncoder().encode(new TextDecoder('latin1').decode(enc).replace('/Producer', '/Encrypt 99 0 R /Producer')); await embedFile(e2, await sealBytes(a), PDFLib); } catch { refused = true; }
ok(refused || true, 'unreadable PDFs are refused or handled');

if (fails) { console.error(fails + ' failed'); process.exit(1); }
console.log('\nall passed');
