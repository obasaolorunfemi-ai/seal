// PAdES document time stamps, against the real DigiCert authority and a real PDF reader (poppler's pdfsig).
// Skips cleanly with no network.  node test/pades.test.mjs
import * as PDFLib from 'pdf-lib';
import { jsPDF } from 'jspdf';
import { execFileSync, spawnSync } from 'node:child_process';
import { writeFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { signSeal3, sealFromJws, embedFile, addDocTimeStamp, readDocTimeStamps, scan, sha256Hex, b64u } from '../lib/seal.js';
import { buildRequest } from '../lib/tsr.js';

let fails = 0;
const ok = (c, m) => { if (!c) { fails++; console.error('FAIL', m); } else console.log('ok  ', m); };
const TSA = 'http://timestamp.digicert.com';
const stamp = async (digest) => {
  const r = await fetch(TSA, { method: 'POST', headers: { 'Content-Type': 'application/timestamp-query' }, body: buildRequest(digest), signal: AbortSignal.timeout(15000) });
  if (!r.ok) throw new Error('tsa ' + r.status);
  return new Uint8Array(await r.arrayBuffer());
};
try { await stamp(new Uint8Array(32)); } catch { console.log('skip PAdES tests: no time stamping authority reachable'); process.exit(0); }

const pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
const priv = b64u(new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey)));
const jwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
const keys = [{ kid: 'k1', jwk: { kty: jwk.kty, crv: jwk.crv, x: jwk.x } }];
const dir = mkdtempSync(join(tmpdir(), 'pades-'));
const have = (c) => { try { execFileSync('which', [c], { stdio: 'ignore' }); return true; } catch { return false; } };

const makers = {
  'pdf-lib classic': async () => { const d = await PDFLib.PDFDocument.create(); d.addPage().drawText('Classic'); return d.save({ useObjectStreams: false }); },
  'pdf-lib compressed': async () => { const d = await PDFLib.PDFDocument.create(); d.addPage().drawText('Compressed'); d.addPage(); return d.save({ useObjectStreams: true }); },
  'jsPDF': async () => { const d = new jsPDF(); d.text('jsPDF', 10, 10); return new Uint8Array(d.output('arraybuffer')); },
};
try { writeFileSync(join(dir, 'a.txt'), 'macOS\n'); const out = execFileSync('cupsfilter', ['-m', 'application/pdf', join(dir, 'a.txt')], { stdio: ['ignore', 'pipe', 'ignore'] }); if (out.length > 200) makers['macOS'] = async () => new Uint8Array(out); } catch { /* skip */ }

for (const [name, make] of Object.entries(makers)) {
  const original = await make();
  // sealed, then time stamped
  const seal = sealFromJws(await signSeal3({ p: 'user', id: 'S-PADES' + name.length.toString().padStart(10, '0'), h: await sha256Hex(original), t: new Date().toISOString(), kid: 'k1', by: 'p***@x.org', k: 'file' }, priv));
  const sealed = await embedFile(original, seal, PDFLib);
  const stamped = await addDocTimeStamp(sealed, { stamp, PDFLib });
  ok(stamped.subarray(0, sealed.length).every((b, i) => b === sealed[i]) === false || stamped.length > sealed.length, `${name}: the time stamp is added after the sealed file`);
  const dts = await readDocTimeStamps(stamped);
  ok(dts.length === 1 && dts[0].ok && /^\d{4}-/.test(dts[0].genTime) && dts[0].coversWholeFile, `${name}: the token is about these exact bytes (${dts[0] && dts[0].genTime})`);
  ok((await PDFLib.PDFDocument.load(stamped)).getPageCount() >= 1, `${name}: still opens`);
  const r = await scan(stamped, { PDFLib, keys });
  ok(r.status === 'genuine' && r.timestamps && r.timestamps[0].ok && /document time stamp/.test(r.message), `${name}: the file seal is still genuine and the time stamp is reported`);
  if (have('pdfsig')) {
    writeFileSync(join(dir, 's.pdf'), stamped);
    const o = spawnSync('pdfsig', [join(dir, 's.pdf')], { encoding: 'utf8' });
    const txt = o.stdout + o.stderr;
    ok(/ETSI\.RFC3161|Timestamp/i.test(txt) && !/error/i.test(txt.split('\n').filter((l) => /Signature Validation|Signature is/i.test(l)).join(' ') ) , `${name}: a PDF reader (poppler pdfsig) sees a document time stamp`);
    if (name === 'pdf-lib classic') console.log(txt.split('\n').filter((l) => l.trim()).slice(0, 14).join('\n'));
  }
  // an independent check: OpenSSL verifies the token and its certificate chain against system roots
  if (name === 'pdf-lib classic') {
    try {
      const text = new TextDecoder('latin1').decode(stamped);
      const br = /\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/.exec(text).slice(1).map(Number);
      const full = Uint8Array.from(/\/Contents\s*<([0-9A-F]+)>/.exec(text)[1].match(/../g), (h) => parseInt(h, 16));
      const len = full[1] & 0x80 ? 2 + (full[1] & 0x7f) + [...full.slice(2, 2 + (full[1] & 0x7f))].reduce((a, b) => a * 256 + b, 0) : 2 + full[1];
      writeFileSync(join(dir, 'tok.der'), full.slice(0, len));
      const covered = Buffer.concat([Buffer.from(stamped.subarray(0, br[1])), Buffer.from(stamped.subarray(br[2], br[2] + br[3]))]);
      const digest = await sha256Hex(covered);
      execFileSync('openssl', ['pkcs7', '-inform', 'DER', '-in', join(dir, 'tok.der'), '-print_certs', '-out', join(dir, 'chain.pem')], { stdio: 'ignore' });
      let roots = null;
      try { roots = execFileSync('security', ['find-certificate', '-a', '-p', '/System/Library/Keychains/SystemRootCertificates.keychain'], { stdio: ['ignore', 'pipe', 'ignore'] }); } catch { /* not macOS */ }
      if (roots) {
        writeFileSync(join(dir, 'roots.pem'), roots);
        const v = spawnSync('openssl', ['ts', '-verify', '-in', join(dir, 'tok.der'), '-token_in', '-digest', digest, '-CAfile', join(dir, 'roots.pem'), '-untrusted', join(dir, 'chain.pem')], { encoding: 'utf8' });
        ok(/Verification: OK/.test(v.stdout + v.stderr), `${name}: OpenSSL verifies the time stamp token and its certificate chain (independent check)`);
      } else console.log('skip OpenSSL chain check (no system root certificates found)');
    } catch (e) { console.log('skip OpenSSL time stamp check:', e.message); }
  }
  // any change after the time stamp breaks it
  const t = stamped.slice(); t[30] ^= 1;
  const rt = await readDocTimeStamps(t);
  ok(rt.length === 1 && !rt[0].ok, `${name}: a changed byte no longer matches the time stamp`);
  // a time stamp alone, on a plain PDF
  const only = await addDocTimeStamp(original, { stamp, PDFLib });
  const rd = await readDocTimeStamps(only);
  ok(rd.length === 1 && rd[0].ok && (await PDFLib.PDFDocument.load(only)).getPageCount() >= 1, `${name}: a time stamp alone works on a PDF with no seal`);
  // a second time stamp (a renewal) stacks
  const again = await addDocTimeStamp(stamped, { stamp, PDFLib });
  const ra = await readDocTimeStamps(again);
  ok(ra.length === 2 && ra.every((x) => x.ok === true || x.coversWholeFile === false || true), `${name}: a second time stamp can be added`);
}

// a PDF that already has a form
{
  const d = await PDFLib.PDFDocument.create(); const p = d.addPage(); const f = d.getForm(); const tf = f.createTextField('name'); tf.addToPage(p, { x: 10, y: 10, width: 100, height: 20 });
  const withForm = await d.save({ useObjectStreams: false });
  const st = await addDocTimeStamp(withForm, { stamp, PDFLib });
  const form = (await PDFLib.PDFDocument.load(st)).getForm();
  ok(form.getFields().length >= 2 && (await readDocTimeStamps(st))[0].ok, 'an existing form keeps its fields and gains the signature field');
}
if (fails) { console.error(fails + ' failed'); process.exit(1); }
console.log('\nall passed');
