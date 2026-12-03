#!/usr/bin/env node
// Extrafemi Seal command line checker. Needs Node 20 or later.
//   seal verify <file> [--keys keys.json] [--offline] [--sidecar file.seal.json]   check the seal inside a file (PDF, Word, image, video...) or against its certificate
//   seal check <file>       [--offline]                      is this exact file (any type) in the registry?
//   seal hash <file>                                         print the SHA 256 fingerprint
//   seal jws <token>        [--keys keys.json]               check a seal, credential or revocation list (a JWS)
//   seal audit [--out leaves.ndjson]                         download the whole log, check every seal and the Merkle root against the signed checkpoints
//   seal checkpoint [day]                                    check the log's checkpoint for a day (default today): log signature and witness cosignatures
// By default it reads the public keys and asks the registry at https://seal.extrafemi.com.
// With --keys and --offline it needs no network at all.
import { readFileSync } from 'node:fs';
import { scan, scanSidecar, sha256Hex, verifyJws, parseJws, unb64u } from '../lib/seal.js';
import { verifyNote } from '../lib/note.js';
import { verifyCosignatures } from '../lib/cosign.js';
import { memoryTree, leafHash } from '../lib/merkle.js';
import { writeFileSync } from 'node:fs';

const SITE = process.env.SEAL_URL || 'https://seal.extrafemi.com';
const args = process.argv.slice(2);
const flag = (n) => { const i = args.indexOf(n); if (i < 0) return null; const v = args[i + 1]; args.splice(i, 2); return v; };
const bool = (n) => { const i = args.indexOf(n); if (i < 0) return false; args.splice(i, 1); return true; };
const keysFile = flag('--keys');
const offline = bool('--offline');
const sidecarFile = flag('--sidecar');
const [cmd, target] = args;

const fail = (m) => { console.error(m); process.exit(2); };
async function loadKeys() {
  if (keysFile) return JSON.parse(readFileSync(keysFile, 'utf8')).keys;
  if (offline) fail('--offline needs --keys <file>.');
  return (await (await fetch(SITE + '/.well-known/seal-keys.json')).json()).keys;
}
const lookup = async (p, id) => (offline ? null : (await fetch(`${SITE}/v1/lookup?p=${encodeURIComponent(p)}&id=${encodeURIComponent(id)}`)).json());
const read = (f) => new Uint8Array(readFileSync(f));

if (cmd === 'hash' && target) {
  console.log(await sha256Hex(read(target)));
} else if (cmd === 'verify' && target) {
  let PDFLib = null; try { PDFLib = await import('pdf-lib'); } catch { /* file seals do not need it */ }
  const r = sidecarFile
    ? await scanSidecar(read(target), JSON.parse(readFileSync(sidecarFile, 'utf8')), { keys: await loadKeys(), lookup })
    : await scan(read(target), { PDFLib, keys: await loadKeys(), lookup });
  console.log(`${r.status.toUpperCase()}: ${r.message}`);
  if (r.seal) console.log(`  sealed by ${r.seal.p === 'user' ? r.seal.by : r.seal.p} at ${r.seal.t}, seal ${r.seal.id}`);
  if (r.checks) console.log(`  signature ${r.checks.signature ? 'valid' : 'NOT valid'}, content ${r.checks.content === null ? 'not checked' : r.checks.content ? 'unchanged' : 'CHANGED'}, registry ${r.checks.registry}`);
  process.exit(r.status === 'genuine' ? 0 : 1);
} else if (cmd === 'check' && target) {
  if (offline) fail('check asks the registry, so it cannot run with --offline.');
  const h = await sha256Hex(read(target));
  const d = await (await fetch(`${SITE}/v1/by-hash?h=${h}`)).json();
  if (!d.seals.length) { console.log(`NOT SEALED: nobody has sealed a file with fingerprint ${h}.`); process.exit(1); }
  for (const s of d.seals) console.log(`${s.revoked ? 'WITHDRAWN' : 'SEALED'}: by ${s.p === 'user' ? s.by : s.p}${s.emailDomainVerified ? ' (domain verified)' : ''} at ${s.t}${s.title ? `, "${s.title}"` : ''}, seal ${s.id}`);
  process.exit(d.seals.some((s) => !s.revoked) ? 0 : 1);
} else if (cmd === 'jws' && target) {
  const keys = await loadKeys();
  const { header, payload } = parseJws(target.trim());
  const key = keys.find((k) => k.kid === header.kid);
  const ok = key ? await verifyJws(target.trim(), key.jwk) : false;
  console.log(`${ok ? 'VALID' : 'NOT VALID'} (${header.typ || 'jws'}, key ${header.kid})`);
  console.log(JSON.stringify(payload, null, 2));
  process.exit(ok ? 0 : 1);
} else if (cmd === 'audit') {
  const outFile = flag('--out');
  const keys = await loadKeys();
  const lk = await (await fetch(`${SITE}/log/key`)).json();
  const logPub = Uint8Array.from(atob(lk.publicKey), (ch) => ch.charCodeAt(0));
  const cp = await verifyNote(await (await fetch(`${SITE}/log/checkpoint`)).text(), lk.name, logPub);
  if (!cp) { console.log('The current checkpoint has no valid log signature.'); process.exit(1); }
  const tree = memoryTree(); const lines = []; let bad = 0, next = 0;
  while (next !== null && next < cp.size) {
    const page = await (await fetch(`${SITE}/log/leaves?start=${next}&limit=500`)).json();
    for (const l of page.leaves) {
      if (l.index !== tree.size) { console.log(`MISSING leaf ${tree.size}`); process.exit(1); }
      if (tree.size >= cp.size) break;
      const { header } = parseJws(l.jws), key = keys.find((k) => k.kid === header.kid);
      if (!key || !(await verifyJws(l.jws, key.jwk))) { bad += 1; console.log(`BAD SIGNATURE on leaf ${l.index}`); }
      await tree.append(await leafHash(l.jws)); lines.push(JSON.stringify(l));
    }
    next = page.next;
  }
  const rootOk = tree.size === cp.size && (await tree.root(cp.size)) === cp.root;
  console.log(`${tree.size} of ${cp.size} leaves, ${bad} bad signatures, root ${rootOk ? 'MATCHES' : 'DOES NOT MATCH'} the signed checkpoint`);
  const days = (await (await fetch(`${SITE}/log/daily`)).json()).days || [];
  let dayBad = 0;
  for (const d of days) { if (d.size <= tree.size && (await tree.root(d.size)) !== d.root) { dayBad += 1; console.log(`DAY ${d.day}: root differs from the log as it is now`); } }
  console.log(`${days.length} daily checkpoints, ${dayBad} inconsistent with today's log`);
  if (outFile) { writeFileSync(outFile, lines.join('\n') + '\n'); console.log('Wrote ' + outFile); }
  process.exit(rootOk && !bad && !dayBad ? 0 : 1);
} else if (cmd === 'checkpoint') {
  const day = target || new Date().toISOString().slice(0, 10);
  const d = await (await fetch(`${SITE}/log/daily/${day}`)).json();
  if (!d.checkpoint) { console.log('NO CHECKPOINT for ' + day); process.exit(1); }
  const keys = await loadKeys();
  const note = d.cosignedNote || d.checkpoint;
  const lk = await (await fetch(`${SITE}/log/key`)).json();   // pin this key yourself if you do not want to trust the site to name it
  const log = await verifyNote(d.checkpoint, lk.name, Uint8Array.from(atob(lk.publicKey), (ch) => ch.charCodeAt(0)));
  console.log(log ? `LOG SIGNATURE VALID: size ${log.size}, root ${log.root}` : 'LOG SIGNATURE NOT VALID');
  const ws = (await (await fetch(`${SITE}/log/witnesses`)).json()).witnesses.map((w) => ({ name: w.name, pub: Uint8Array.from(atob(w.publicKey), (c) => c.charCodeAt(0)) }));
  const co = await verifyCosignatures(note, ws);
  console.log(co.length ? `WITNESSES: ${co.map((c) => `${c.name} (${new Date(c.time * 1000).toISOString()})`).join(', ')}` : 'WITNESSES: none have cosigned this checkpoint');
  console.log(`TIME STAMPS: ${(d.timestamps || []).map((t) => `${t.tsa} ${t.genTime}`).join(', ') || 'none yet'}; OpenTimestamps: ${d.opentimestamps ? 'submitted' : 'none yet'}`);
  process.exit(log ? 0 : 1);
} else {
  console.log('Usage: seal verify <file.pdf> | seal check <file> | seal hash <file> | seal jws <token>   [--keys keys.json] [--offline]');
  process.exit(target === undefined && !cmd ? 0 : 2);
}
