// The visible QR code: drawn on a PDF, rendered by a real PDF reader (poppler), and read back by a QR decoder.
//   node test/stamp.test.mjs
import * as PDFLib from 'pdf-lib';
import { jsPDF } from 'jspdf';
import jsQR from 'jsqr';
import { PNG } from 'pngjs';
import { execFileSync } from 'node:child_process';
import { writeFileSync, readFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { stampPdf } from '../lib/stamp.js';
import { signSeal3, sealFromJws, embedAny, scan, sha256Hex, b64u } from '../lib/seal.js';

let fails = 0;
const ok = (c, m) => { if (!c) { fails++; console.error('FAIL', m); } else console.log('ok  ', m); };
const dir = mkdtempSync(join(tmpdir(), 'stamp-'));
const pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
const priv = b64u(new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey)));
const jwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
const keys = [{ kid: 'k1', jwk: { kty: jwk.kty, crv: jwk.crv, x: jwk.x } }];

const makers = {
  'pdf-lib A4': async () => { const d = await PDFLib.PDFDocument.create(); d.addPage([595, 842]).drawText('First'); d.addPage([595, 842]).drawText('Last page'); return d.save({ useObjectStreams: false }); },
  'pdf-lib Letter, compressed': async () => { const d = await PDFLib.PDFDocument.create(); d.addPage([612, 792]).drawText('Hello'); return d.save({ useObjectStreams: true }); },
  'jsPDF': async () => { const d = new jsPDF(); d.text('From jsPDF', 10, 10); return new Uint8Array(d.output('arraybuffer')); },
};
for (const [name, make] of Object.entries(makers)) {
  const original = await make();
  const id = 'S-' + 'ABCDEFGHJKLMNPQR';
  const url = `https://seal.extrafemi.com/v/${id}`;
  const stamped = await stampPdf(original, { id, url }, PDFLib);
  const pages = (await PDFLib.PDFDocument.load(stamped)).getPageCount();
  ok(pages === (await PDFLib.PDFDocument.load(original)).getPageCount(), `${name}: same number of pages`);
  writeFileSync(join(dir, 'p.pdf'), stamped);
  const render = !process.env.SEAL_TEST_NO_TOOLS && (() => { try { execFileSync('which', ['pdftoppm'], { stdio: 'ignore' }); return true; } catch { return false; } })();
  let file;
  if (render) {
  execFileSync('pdftoppm', ['-r', '200', '-f', String(pages), '-l', String(pages), '-png', join(dir, 'p.pdf'), join(dir, 'page')], { stdio: 'ignore' });
  file = execFileSync('ls', [dir]).toString().split('\n').find((f) => /^page.*\.png$/.test(f));
  const png = PNG.sync.read(readFileSync(join(dir, file)));
  const code = jsQR(new Uint8ClampedArray(png.data), png.width, png.height);
  ok(code && code.data === url, `${name}: a QR decoder reads the stamp from the rendered page and gets the seal address`);
  } else console.log(`skip: ${name}: no pdftoppm here, so the rendered QR code is not decoded`);
  // the seal covers the stamp
  const seal = sealFromJws(await signSeal3({ p: 'user', id, h: await sha256Hex(stamped), t: new Date().toISOString(), kid: 'k1', by: 'q***@x.org', k: 'file' }, priv));
  const sealed = await embedAny(stamped, seal, PDFLib);
  ok((await scan(sealed, { PDFLib, keys })).status === 'genuine', `${name}: the stamped and sealed PDF scans as genuine`);
  const stripped = await embedAny(original, seal, PDFLib);
  ok((await scan(stripped, { PDFLib, keys })).status === 'altered', `${name}: removing the stamp is detected (the seal covers it)`);
  if (file) execFileSync('rm', ['-f', join(dir, file)]);
}
if (fails) { console.error(fails + ' failed'); process.exit(1); }
console.log('\nall passed');
