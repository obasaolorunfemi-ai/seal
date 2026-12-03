// The witness, end to end: it starts the witness Worker itself (wrangler dev, local) with throwaway keys and
// plays a log against it.  node test/witness.test.mjs
import { spawn } from 'node:child_process';
import { memoryTree, leafHash, consistencyPath } from '../lib/merkle.js';
import { checkpointBody, signNote } from '../lib/note.js';
import { verifyCosignatures } from '../lib/cosign.js';
import { b64u } from '../lib/seal.js';

let fails = 0;
const ok = (c, m) => { if (!c) { fails++; console.error('FAIL', m); } else console.log('ok  ', m); };
const b64 = (u8) => btoa(String.fromCharCode(...u8));
const keypair = async () => { const p = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']); return { priv: p.privateKey, pkcs8: b64u(new Uint8Array(await crypto.subtle.exportKey('pkcs8', p.privateKey))), pub: new Uint8Array(await crypto.subtle.exportKey('raw', p.publicKey)) }; };
const log = await keypair(), wit = await keypair(), rogue = await keypair();
const ORIGIN = 'test.example/log', LOGNAME = 'test.example', WNAME = 'witness.test';
const PORT = 8790, BASE = `http://localhost:${PORT}`;

const child = spawn('npx', ['wrangler', 'dev', '--local', '-c', 'witness/wrangler.jsonc', '--port', String(PORT), '--persist-to', '/tmp/witness-test-state-' + Date.now(),
  '--var', `WITNESS_NAME:${WNAME}`, '--var', `WITNESS_PRIVATE_KEY:${wit.pkcs8}`, '--var', `WITNESS_PUBLIC_KEY:${b64(wit.pub)}`, '--var', `LOGS:${ORIGIN}|${LOGNAME}|${b64(log.pub)}`], { stdio: 'ignore' });
const stop = () => { try { child.kill('SIGKILL'); } catch { /* gone */ } };
process.on('exit', stop);
let up = false;
for (let i = 0; i < 60 && !up; i++) { try { up = (await fetch(BASE + '/')).ok; } catch { await new Promise((r) => setTimeout(r, 1000)); } }
if (!up) { console.error('the witness did not start'); stop(); process.exit(1); }

const tree = memoryTree();
const grow = async (n) => { for (let i = 0; i < n; i++) await tree.append(await leafHash('entry ' + tree.size)); };
const note = async (size, key = log, name = LOGNAME, origin = ORIGIN) => signNote(checkpointBody(origin, size, await tree.root(size)), name, key.pub, key.priv);
const add = async (old, proof, n) => fetch(BASE + '/add-checkpoint', { method: 'POST', body: `old ${old}\n${proof.map((h) => b64(Uint8Array.from(h.match(/../g), (x) => parseInt(x, 16)))).join('\n')}${proof.length ? '\n' : ''}\n${n}` });
const verify = async (n, text) => verifyCosignatures(n.replace(/\n+$/, '') + '\n' + text, [{ name: WNAME, pub: wit.pub }]);

await grow(3);
let n3 = await note(3);
let r = await add(0, [], n3);
ok(r.status === 200, 'a first checkpoint is cosigned');
const c3 = await verify(n3, await r.text());
ok(c3.length === 1 && c3[0].name === WNAME && Math.abs(c3[0].time - Date.now() / 1000) < 60, 'the cosignature verifies against the witness key, with a time');
ok((await verifyCosignatures(n3.replace(/\n+$/, '') + '\n' + await (await add(3, [], n3)).text(), [{ name: WNAME, pub: rogue.pub }])).length === 0, 'it does not verify against another key');

await grow(5);
const n8 = await note(8);
r = await add(0, [], n8);
ok(r.status === 409 && (await r.text()).trim() === '3' && r.headers.get('content-type').startsWith('text/x.tlog.size'), 'a stale "old" size gets 409 with the witness\'s size');
r = await add(3, await consistencyPath(3, 8, tree.getNode), n8);
ok(r.status === 200 && (await verify(n8, await r.text())).length === 1, 'a larger checkpoint with a valid consistency proof is cosigned');
r = await add(8, [], n8);
ok(r.status === 200, 'asking again for the same checkpoint is fine');

// a log that forks: a different tree of the same size, or a proof that does not match
const fork = memoryTree(); for (let i = 0; i < 12; i++) await fork.append(await leafHash('forked ' + i));
const nFork = await signNote(checkpointBody(ORIGIN, 12, await fork.root(12)), LOGNAME, log.pub, log.priv);
r = await add(8, await consistencyPath(8, 12, fork.getNode), nFork);
ok(r.status === 422, 'a checkpoint that is not an extension of what the witness saw is refused (422)');
await grow(4);
const n12 = await note(12);
r = await add(8, [], n12);
ok(r.status === 422, 'a missing consistency proof is refused');
r = await add(8, await consistencyPath(8, 12, tree.getNode), n12);
ok(r.status === 200, 'the honest extension is cosigned');
const n5 = await note(5);
r = await add(12, [], n5);
ok(r.status === 409, 'a checkpoint smaller than the witness has seen is refused (a log must not shrink)');

// who may ask
r = await add(0, [], await note(12, rogue));
ok(r.status === 403, 'a checkpoint signed by the wrong key is refused (403)');
r = await add(0, [], await note(12, log, LOGNAME, 'other.example/log'));
ok(r.status === 404, 'a log the witness does not follow is refused (404)');
r = await fetch(BASE + '/add-checkpoint', { method: 'POST', body: 'garbage' });
ok(r.status === 400, 'malformed requests are refused (400)');
ok((await fetch(BASE + '/add-checkpoint')).status === 405, 'only POST is accepted');
ok((await (await fetch(BASE + '/')).text()).includes(ORIGIN), 'the front page says which logs it follows');

stop();
if (fails) { console.error(fails + ' failed'); process.exit(1); }
console.log('\nall passed');
