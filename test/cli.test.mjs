// The command line checker, offline, with a throwaway key.  node test/cli.test.mjs
import * as PDFLib from 'pdf-lib';
import { execFileSync, spawnSync } from 'node:child_process';
import { writeFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { signSeal3, sealFromJws, embedFile, sha256Hex, b64u } from '../lib/seal.js';

let fails = 0;
const ok = (c, m) => { if (!c) { fails++; console.error('FAIL', m); } else console.log('ok  ', m); };
const pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
const priv = b64u(new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey)));
const jwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
const dir = mkdtempSync(join(tmpdir(), 'sealcli-'));
writeFileSync(join(dir, 'keys.json'), JSON.stringify({ keys: [{ kid: 'k1', jwk: { kty: jwk.kty, crv: jwk.crv, x: jwk.x } }] }));
const d = await PDFLib.PDFDocument.create(); d.addPage().drawText('cli'); const pdf = await d.save({ useObjectStreams: false });
const jws = await signSeal3({ p: 'user', id: 'S-CLITEST000000001', h: await sha256Hex(pdf), t: new Date().toISOString(), kid: 'k1', by: 'c***@x.org', k: 'file' }, priv);
const sealed = await embedFile(pdf, sealFromJws(jws), PDFLib);
writeFileSync(join(dir, 'ok.pdf'), sealed);
const bad = sealed.slice(); bad[25] ^= 1; writeFileSync(join(dir, 'bad.pdf'), bad);
const run = (...a) => spawnSync('node', ['bin/seal.mjs', ...a], { encoding: 'utf8' });

let r = run('verify', join(dir, 'ok.pdf'), '--keys', join(dir, 'keys.json'), '--offline');
ok(r.status === 0 && /^GENUINE/.test(r.stdout) && /c\*\*\*@x\.org/.test(r.stdout), 'verify: a sealed PDF is genuine, offline');
r = run('verify', join(dir, 'bad.pdf'), '--keys', join(dir, 'keys.json'), '--offline');
ok(r.status === 1 && /^ALTERED/.test(r.stdout), 'verify: a changed PDF exits 1 and says altered');
r = run('hash', join(dir, 'ok.pdf'));
ok(r.stdout.trim() === await sha256Hex(sealed), 'hash: prints the SHA 256 fingerprint');
r = run('jws', jws, '--keys', join(dir, 'keys.json'), '--offline');
ok(r.status === 0 && /^VALID/.test(r.stdout) && /"iss": "did:web:seal.extrafemi.com"/.test(r.stdout), 'jws: a seal token verifies and prints its payload');
const side = { type: 'extrafemi-seal-sidecar', version: 1, file: 'ok.pdf', size: pdf.length, seal: jws, verify: '' };
writeFileSync(join(dir, 'ok.pdf.seal.json'), JSON.stringify(side));
writeFileSync(join(dir, 'plain.pdf'), pdf);
r = run('verify', join(dir, 'plain.pdf'), '--sidecar', join(dir, 'ok.pdf.seal.json'), '--keys', join(dir, 'keys.json'), '--offline');
ok(r.status === 0 && /^GENUINE/.test(r.stdout), 'verify: a file checks against its sidecar certificate, offline');
r = run('verify', join(dir, 'bad.pdf'), '--sidecar', join(dir, 'ok.pdf.seal.json'), '--keys', join(dir, 'keys.json'), '--offline');
ok(r.status === 1, 'verify: a different file does not match the sidecar');
r = run('verify', join(dir, 'ok.pdf'), '--offline');
ok(r.status === 2, '--offline without --keys is refused');
if (fails) { console.error(fails + ' failed'); process.exit(1); }
console.log('\nall passed');
