// Seals in Word, Excel, EPUB, ZIP, PNG, JPEG, GIF, MP4, and sidecar certificates for everything else.
// Checked with real readers where this machine has them (unzip, Python zipfile, macOS textutil and sips, ffprobe).
//   node test/formats.test.mjs
import * as PDFLib from 'pdf-lib';
import { execFileSync, spawnSync } from 'node:child_process';
import { writeFileSync, readFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { signSeal3, sealFromJws, embedAny, scan, scanSidecar, makeSidecar, sha256Hex, sniff, b64u } from '../lib/seal.js';

let fails = 0;
const ok = (c, m) => { if (!c) { fails++; console.error('FAIL', m); } else console.log('ok  ', m); };
const pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
const priv = b64u(new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey)));
const jwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
const keys = [{ kid: 'k1', jwk: { kty: jwk.kty, crv: jwk.crv, x: jwk.x } }];
const dir = mkdtempSync(join(tmpdir(), 'fmt-'));
const have = (c) => spawnSync('which', [c]).status === 0;
const sealOf = async (bytes, id) => sealFromJws(await signSeal3({ p: 'user', id, h: await sha256Hex(bytes), t: new Date().toISOString(), kid: 'k1', by: 'f***@x.org', k: 'file' }, priv));
const py = (code) => execFileSync('python3', ['-c', code], { encoding: 'utf8' });

// ---- build sample files ----
py(`
import zipfile
def z(path, files):
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as f:
        for n, d in files: f.writestr(n, d)
z('${dir}/a.docx', [('[Content_Types].xml','<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>'),('_rels/.rels','<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>'),('word/document.xml','<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Sealed agreement text</w:t></w:r></w:p></w:body></w:document>')])
z('${dir}/a.zip', [('hello.txt','hello'),('dir/b.txt','b'*5000)])
z('${dir}/a.epub', [('mimetype','application/epub+zip'),('META-INF/container.xml','<container/>'),('c.xhtml','<html/>')])
`);
const NO_TOOLS = !!process.env.SEAL_TEST_NO_TOOLS;       // pretend this machine has none of the native readers (for trying the CI path)
const has = (c) => !NO_TOOLS && have(c);
if (has('sips')) {
  execFileSync('sips', ['-s', 'format', 'png', '/System/Library/CoreServices/DefaultDesktop.heic', '--out', join(dir, 'a.png'), '-Z', '64'], { stdio: 'ignore' });
  execFileSync('sips', ['-s', 'format', 'jpeg', join(dir, 'a.png'), '--out', join(dir, 'a.jpg')], { stdio: 'ignore' });
  execFileSync('sips', ['-s', 'format', 'gif', join(dir, 'a.png'), '--out', join(dir, 'a.gif')], { stdio: 'ignore' });
} else {
  // Without macOS tools: a real 64 pixel PNG made here, and a minimal JPEG and GIF. They are enough to check where a seal
  // goes and that the original bytes stay put; a viewer is not asked to open them.
  const { PNG } = await import('pngjs');
  const png = new PNG({ width: 64, height: 64 });
  for (let i = 0; i < png.data.length; i += 4) { png.data[i] = i % 251; png.data[i + 1] = (i >> 3) % 241; png.data[i + 2] = 90; png.data[i + 3] = 255; }
  writeFileSync(join(dir, 'a.png'), PNG.sync.write(png));
  writeFileSync(join(dir, 'a.jpg'), Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0, 16, 0x4a, 0x46, 0x49, 0x46, 0, 1, 1, 0, 0, 1, 0, 1, 0, 0, 0xff, 0xd9]));
  writeFileSync(join(dir, 'a.gif'), Buffer.from('R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7', 'base64'));
}
if (has('ffmpeg')) execFileSync('ffmpeg', ['-loglevel', 'quiet', '-f', 'lavfi', '-i', 'color=c=red:s=64x64:d=1', '-pix_fmt', 'yuv420p', join(dir, 'a.mp4')], { stdio: 'ignore' });
writeFileSync(join(dir, 'a.txt'), 'plain text that cannot carry a seal\n');

const files = ['a.docx', 'a.zip', 'a.epub', 'a.png', 'a.jpg', 'a.gif'].concat(has('ffmpeg') ? ['a.mp4'] : []);
for (const f of files) {
  const original = new Uint8Array(readFileSync(join(dir, f)));
  const kind = sniff(original);
  ok(!!kind, `${f}: recognised as ${kind}`);
  const sealed = await embedAny(original, await sealOf(original, 'S-FMT' + f.replace(/\W/g, '').toUpperCase().padEnd(12, '0')), PDFLib);
  ok(sealed.length > original.length && sealed.subarray(0, original.length).every((b, i) => b === original[i]), `${f}: the original bytes are untouched`);
  const r = await scan(sealed, { PDFLib, keys, lookup: async () => ({ registered: true, h: await sha256Hex(original), revoked: false }) });
  ok(r.status === 'genuine' && r.checks.content === true && r.checks.registry === 'registered', `${f}: scans as genuine`);
  const t = sealed.slice(); t[Math.floor(original.length / 2)] ^= 1;
  ok((await scan(t, { PDFLib, keys })).status === 'altered', `${f}: one changed byte is detected`);
  const longer = new Uint8Array(sealed.length + 4); longer.set(sealed); longer.set([0x50, 0x4b, 5, 6], sealed.length);
  ok((await scan(longer, { PDFLib, keys })).status === 'added', `${f}: bytes added after the seal are reported as added, not genuine`);
  writeFileSync(join(dir, 's-' + f), sealed);
  // real readers
  if (/zip|docx|epub/.test(f)) {
    ok(spawnSync('unzip', ['-tqq', join(dir, 's-' + f)]).status === 0, `${f}: unzip tests the sealed file clean`);
    const names = JSON.parse(py(`import zipfile,json;z=zipfile.ZipFile('${dir}/s-${f}');print(json.dumps([z.testzip(), z.namelist()]))`));
    const was = JSON.parse(py(`import zipfile,json;print(json.dumps(zipfile.ZipFile('${dir}/${f}').namelist()))`));
    ok(names[0] === null && names[1].length === was.length + 1 && was.every((n) => names[1].includes(n)), `${f}: Python's zipfile reads every original entry plus the seal`);
  }
  if (f === 'a.docx' && has('textutil')) {
    execFileSync('textutil', ['-convert', 'txt', '-output', join(dir, 'out.txt'), join(dir, 's-a.docx')], { stdio: 'ignore' });
    ok(readFileSync(join(dir, 'out.txt'), 'utf8').includes('Sealed agreement text'), 'a.docx: macOS text reader still reads the sealed document');
  }
  if (/png|jpg|gif/.test(f) && has('sips')) {
    const w = execFileSync('sips', ['-g', 'pixelWidth', join(dir, 's-' + f)], { encoding: 'utf8' });
    ok(/pixelWidth: 64/.test(w), `${f}: macOS image reader still decodes the sealed image`);
  }
  if (f === 'a.mp4') {
    const d = JSON.parse(execFileSync('ffprobe', ['-v', 'error', '-show_entries', 'format=duration', '-of', 'json', join(dir, 's-a.mp4')], { encoding: 'utf8' }));
    ok(Number(d.format.duration) > 0.5, 'a.mp4: ffprobe still reads the sealed video');
  }
}

// ---- types that cannot carry a seal ----
const txt = new Uint8Array(readFileSync(join(dir, 'a.txt')));
let refused = false; try { await embedAny(txt, await sealOf(txt, 'S-FMTTXT0000000001'), PDFLib); } catch { refused = true; }
ok(refused, 'plain text cannot carry a seal inside it');
const seal = await sealOf(txt, 'S-FMTTXT0000000002');
const side = makeSidecar(seal, 'a.txt', txt.length);
ok(side.type === 'extrafemi-seal-sidecar' && side.seal === seal.jws && /\/v\/S-FMTTXT0000000002$/.test(side.verify), 'a sidecar certificate is a small JSON file with the seal');
let r = await scanSidecar(txt, JSON.parse(JSON.stringify(side)), { keys, lookup: async () => ({ registered: true, h: seal.h, revoked: false }) });
ok(r.status === 'genuine' && r.checks.registry === 'registered', 'the file and its sidecar check out');
ok((await scanSidecar(new TextEncoder().encode('different'), side, { keys })).status === 'altered', 'a different file does not match the sidecar');
const forged = { ...side, seal: side.seal.split('.').map((p, i) => (i === 2 ? p.slice(0, -2) + (p.endsWith('AA') ? 'BB' : 'AA') : p)).join('.') };
ok((await scanSidecar(txt, forged, { keys })).status === 'altered', 'a forged sidecar fails its signature');
ok((await scanSidecar(txt, { hello: 1 }, { keys })).status === 'unreadable', 'something that is not a sidecar is refused');
// a sidecar works for appendable types too (when a chat app strips the embedded seal)
const png = new Uint8Array(readFileSync(join(dir, 'a.png')));
const sp = await sealOf(png, 'S-FMTPNGSIDE00001');
ok((await scanSidecar(png, makeSidecar(sp, 'a.png', png.length), { keys })).status === 'genuine', 'an image stripped of its seal still checks against its sidecar');

if (fails) { console.error(fails + ' failed'); process.exit(1); }
console.log('\nall passed');
