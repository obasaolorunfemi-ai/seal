// A transparency log witness (C2SP tlog-witness). Anyone can run one: it follows the logs listed in LOGS,
// and for each checkpoint it is shown it checks that the log's own signature is valid and that the log has
// only grown since the last checkpoint this witness signed, then adds its cosignature.
//
//   POST /add-checkpoint     body: "old <size>\n" + base64 consistency proof lines + "\n" + the signed checkpoint
//        200  one or more cosignature lines          404 unknown log   403 bad log signature
//        409  the witness's own size (Content-Type text/x.tlog.size) 422 the proof does not check out
//   GET  /                   who this witness is, and the logs it follows
//
// Configuration (Worker variables and secrets):
//   WITNESS_NAME           the name that appears on cosignatures, for example witness.example.org
//   WITNESS_PRIVATE_KEY    secret: Ed25519 private key, PKCS8 base64url (see witness/keygen.mjs)
//   WITNESS_PUBLIC_KEY     the matching public key, raw 32 bytes, base64
//   LOGS                   comma separated "origin|log key name|log public key (raw 32 bytes, base64)"
import { verifyNote } from '../lib/note.js';
import { verifyConsistency } from '../lib/merkle.js';
import { cosign } from '../lib/cosign.js';
import { unb64u } from '../lib/seal.js';

const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const hex = (u8) => [...u8].map((x) => x.toString(16).padStart(2, '0')).join('');
const text = (status, body, type = 'text/plain; charset=utf-8') => new Response(body, { status, headers: { 'Content-Type': type, 'Cache-Control': 'no-store' } });
const logsOf = (env) => (env.LOGS || '').split(',').map((x) => x.trim()).filter(Boolean).map((x) => { const [origin, name, pub] = x.split('|'); return { origin, name, pub: unb64(pub) }; });

let ready;
const init = (db) => (ready = ready || db.prepare('CREATE TABLE IF NOT EXISTS logs (origin TEXT PRIMARY KEY, size INTEGER NOT NULL, root TEXT NOT NULL)').run());

async function addCheckpoint(request, env) {
  if (request.method !== 'POST') return text(405, 'POST only');
  if (!env.WITNESS_PRIVATE_KEY || !env.WITNESS_NAME || !env.WITNESS_PUBLIC_KEY) return text(503, 'not configured');
  const raw = await request.text();
  if (raw.length > 20000) return text(400, 'too large');
  const lines = raw.split('\n');
  const m = /^old (\d+)$/.exec(lines[0] || '');
  if (!m) return text(400, 'expected "old <size>"');
  const old = Number(m[1]);
  let i = 1; const proof = [];
  while (i < lines.length && lines[i] !== '') { try { proof.push(hex(unb64(lines[i]))); } catch { return text(400, 'bad proof line'); } i++; }
  const note = lines.slice(i + 1).join('\n');
  const origin = (note.split('\n')[0] || '');
  const log = logsOf(env).find((l) => l.origin === origin);
  if (!log) return text(404, 'unknown log');
  const cp = await verifyNote(note, log.name, log.pub);
  if (!cp || cp.origin !== origin) return text(403, 'bad log signature');

  await init(env.DB);
  const known = (await env.DB.prepare('SELECT size, root FROM logs WHERE origin = ?1').bind(origin).first()) || { size: 0, root: '' };
  if (old !== known.size) return text(409, String(known.size), 'text/x.tlog.size');
  if (cp.size < known.size) return text(409, String(known.size), 'text/x.tlog.size');
  if (cp.size === known.size) { if (known.size > 0 && cp.root !== known.root) return text(409, String(known.size), 'text/x.tlog.size'); }
  else if (known.size > 0) {
    if (!(await verifyConsistency(known.size, cp.size, proof, known.root, cp.root))) return text(422, 'bad consistency proof');
  }
  await env.DB.prepare('INSERT INTO logs (origin, size, root) VALUES (?1, ?2, ?3) ON CONFLICT(origin) DO UPDATE SET size = ?2, root = ?3').bind(origin, cp.size, cp.root).run();
  const priv = await crypto.subtle.importKey('pkcs8', unb64u(env.WITNESS_PRIVATE_KEY), { name: 'Ed25519' }, false, ['sign']);
  return text(200, await cosign(cp.body, env.WITNESS_NAME, unb64(env.WITNESS_PUBLIC_KEY), priv));
}

export default {
  async fetch(request, env) {
    const path = new URL(request.url).pathname.replace(/\/+$/, '') || '/';
    if (path === '/add-checkpoint') return addCheckpoint(request, env);
    if (path === '/') return text(200, [`Transparency log witness: ${env.WITNESS_NAME || '(not configured)'}`, `Public key (Ed25519, raw, base64): ${env.WITNESS_PUBLIC_KEY || ''}`, 'Follows:', ...logsOf(env).map((l) => `  ${l.origin}`), '', 'POST /add-checkpoint (C2SP tlog-witness). Source: https://github.com/obasaolorunfemi-ai/seal/tree/main/witness', ''].join('\n'));
    return text(404, 'not found');
  },
};
