// The transparency log. Every seal, as its JWS string, is a leaf in a Merkle tree (RFC 9162). The tree
// root is signed as a C2SP checkpoint, and once a day the checkpoint is anchored outside Extrafemi:
// time stamped by two RFC 3161 authorities and committed to Bitcoin through OpenTimestamps. So a seal's
// existence, order and age can be checked without trusting us, and nothing can be removed or rewritten
// quietly: a later checkpoint must be consistent with an earlier one.
import { leafHash, appendNodes, rangeHash, inclusionPath, consistencyPath, emptyRoot } from '../lib/merkle.js';
import { checkpointBody, signNote } from '../lib/note.js';
import { unb64u } from '../lib/seal.js';
import { buildRequest, readResponse } from '../lib/tsr.js';
import { submit as submitOts } from '../lib/ots.js';
import KEYS from '../keys.json';
import { cosignCheckpoint } from './witness.mjs';

export const ORIGIN = 'seal.extrafemi.com/log';
export const NAME = 'seal.extrafemi.com';
const TSAS = [{ name: 'freetsa.org', url: 'https://freetsa.org/tsr' }, { name: 'digicert', url: 'http://timestamp.digicert.com' }];
const b64 = (u8) => { let s = ''; for (const b of u8) s += String.fromCharCode(b); return btoa(s); };
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

const nodeReader = (env) => async (level, idx) => {
  const r = await env.DB.prepare('SELECT hash FROM nodes WHERE level = ?1 AND idx = ?2').bind(level, idx).first();
  if (!r) throw new Error('log node missing');
  return r.hash;
};
export const logSize = async (env) => (await env.DB.prepare('SELECT COUNT(*) AS n FROM log').first()).n;

// The statements that put one seal in the log, to run in the same batch as the seal's own row.
// Returns { statements, index } or throws if the tree changed under us (caller retries).
export async function appendStatements(env, jws) {
  const n = await logSize(env);
  const leaf = await leafHash(jws);
  const nodes = await appendNodes(n, leaf, nodeReader(env));
  return {
    index: n,
    statements: [
      env.DB.prepare('INSERT INTO log (idx, leaf) VALUES (?1, ?2)').bind(n, leaf),
      ...nodes.map((x) => env.DB.prepare('INSERT OR REPLACE INTO nodes (level, idx, hash) VALUES (?1, ?2, ?3)').bind(x.level, x.index, x.hash)),
    ],
  };
}

export const rootAt = async (env, size) => (size === 0 ? emptyRoot() : rangeHash(0, size, nodeReader(env)));

async function signingKeys(env) {
  const priv = await crypto.subtle.importKey('pkcs8', unb64u(env.SEAL_PRIVATE_KEY), { name: 'Ed25519' }, false, ['sign']);
  const k = KEYS.keys[KEYS.keys.length - 1];
  return { priv, pub: unb64u(k.jwk.x) };
}

// The current checkpoint as a signed note.
export async function currentCheckpoint(env) {
  const size = await logSize(env);
  const root = await rootAt(env, size);
  const { priv, pub } = await signingKeys(env);
  const body = checkpointBody(ORIGIN, size, root);
  return { size, root, body, note: await signNote(body, NAME, pub, priv) };
}

export async function inclusionProof(env, index, size) {
  return (await inclusionPath(index, size, nodeReader(env)));
}
export async function consistencyProof(env, from, to) {
  return consistencyPath(from, to, nodeReader(env));
}

// ---- the daily anchor ----
async function stamp(digest, tsa) {
  try {
    const r = await fetch(tsa.url, { method: 'POST', headers: { 'Content-Type': 'application/timestamp-query' }, body: buildRequest(digest), signal: AbortSignal.timeout(10000) });
    if (!r.ok) return null;
    const bytes = new Uint8Array(await r.arrayBuffer());
    const info = readResponse(bytes);
    if (!info.ok || info.digest !== [...digest].map((x) => x.toString(16).padStart(2, '0')).join('')) return null;
    return { tsa: tsa.name, genTime: info.genTime, tsr: b64(bytes) };
  } catch { return null; }
}

async function anchor(env, day, body) {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(body)));
  const [tsrs, ots] = await Promise.all([Promise.all(TSAS.map((t) => stamp(digest, t))), submitOts(digest)]);
  const anchors = { tsr: tsrs.filter(Boolean), ots: ots ? { calendar: ots.calendar, ots: b64(ots.ots) } : null, digest: [...digest].map((x) => x.toString(16).padStart(2, '0')).join('') };
  await env.DB.prepare('UPDATE checkpoints SET anchors = ?2 WHERE day = ?1').bind(day, JSON.stringify(anchors)).run();
}

// Once a day, on the first activity of the day (no scheduled job needed), fix that day's checkpoint and
// anchor it. waitUntil lets the anchoring finish after the caller has its answer.
export async function ensureDaily(env, ctx) {
  try {
    if (!env.SEAL_PRIVATE_KEY) return;
    const day = new Date().toISOString().slice(0, 10);
    const have = await env.DB.prepare('SELECT day FROM checkpoints WHERE day = ?1').bind(day).first();
    if (have) return;
    const cp = await currentCheckpoint(env);
    if (cp.size === 0) return;
    const ins = await env.DB.prepare('INSERT OR IGNORE INTO checkpoints (day, size, root, note) VALUES (?1, ?2, ?3, ?4)').bind(day, cp.size, cp.root, cp.note).run();
    if (!(ins.meta && ins.meta.changes)) return;
    const job = (async () => {
      await anchor(env, day, cp.body);
      const lines = await cosignCheckpoint(env, cp);
      if (lines.length) await env.DB.prepare('UPDATE checkpoints SET cosigs = ?2 WHERE day = ?1').bind(day, lines.join('\n') + '\n').run();
    })();
    if (ctx && ctx.waitUntil) ctx.waitUntil(job); else await job;
  } catch (e) { console.error('daily checkpoint failed', e && e.message); }
}

export async function dailyList(env) {
  return ((await env.DB.prepare('SELECT day, size, root, anchors, cosigs FROM checkpoints ORDER BY day DESC LIMIT 400').all()).results || []).map((r) => {
    const a = JSON.parse(r.anchors || '{}');
    return { day: r.day, size: r.size, root: r.root, cosigned: (r.cosigs || '').split('\n').filter(Boolean).length, timestamps: (a.tsr || []).map((t) => ({ tsa: t.tsa, genTime: t.genTime })), opentimestamps: !!a.ots };
  });
}
export async function daily(env, day) {
  const r = await env.DB.prepare('SELECT * FROM checkpoints WHERE day = ?1').bind(day).first();
  return r ? { ...r, anchors: JSON.parse(r.anchors || '{}') } : null;
}
export { unb64 };
