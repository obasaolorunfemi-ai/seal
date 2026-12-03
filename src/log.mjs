// The transparency log. Every seal, as its JWS string, is a leaf in a Merkle tree (RFC 9162). The tree
// root is signed as a C2SP checkpoint, and once a day the checkpoint is anchored outside Extrafemi:
// time stamped by two RFC 3161 authorities and committed to Bitcoin through OpenTimestamps. So a seal's
// existence, order and age can be checked without trusting us, and nothing can be removed or rewritten
// quietly: a later checkpoint must be consistent with an earlier one.
import { leafHash, appendNodes, rangeHash, inclusionPath, consistencyPath, emptyRoot } from '../lib/merkle.js';
import { checkpointBody, signNote } from '../lib/note.js';
import { unb64u } from '../lib/seal.js';
import { buildRequest, readResponse } from '../lib/tsr.js';
import { submit as submitOts, upgrade as upgradeOts } from '../lib/ots.js';
import { logSigner, pqSealSigner, slhSigner } from './keys.mjs';
import { pqNoteLine, ALG_ML, ALG_SLH } from '../lib/pq.js';
import { cosignCheckpoint } from './witness.mjs';

export const ORIGIN = 'seal.extrafemi.com/log';
export { logSigner };
export const NAME = 'seal.extrafemi.com';
// FreeTSA and DigiCert sign with RSA. Sigstore's public time stamp authority signs with ECDSA only (checked against its answers), so a
// break of RSA alone does not take all three. OpenTimestamps (Bitcoin) rests on hashes, not signatures.
const TSAS = [{ name: 'freetsa.org', url: 'https://freetsa.org/tsr' }, { name: 'digicert', url: 'http://timestamp.digicert.com' }, { name: 'sigstore', url: 'https://timestamp.sigstore.dev/api/v1/timestamp' }];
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
  const s = await logSigner(env);
  return { priv: s.privateKey, pub: s.pub };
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

// Bitcoin confirms a calendar's transaction a few hours after we submit, so an .ots file starts pending. When there is
// activity, and at most every half hour, ask the calendars for the finished path and swap it into the stored file.
export async function upgradePending(env) {
  try {
    const last = await env.DB.prepare("SELECT v FROM meta WHERE k = 'ots_last'").first();
    if (last && Date.now() - Number(last.v) < 30 * 60 * 1000) return 0;
    await env.DB.prepare("INSERT INTO meta (k, v) VALUES ('ots_last', ?1) ON CONFLICT(k) DO UPDATE SET v = ?1").bind(String(Date.now())).run();
    const rows = (await env.DB.prepare('SELECT day, anchors FROM checkpoints ORDER BY day DESC LIMIT 14').all()).results || [];
    let done = 0;
    for (const r of rows) {
      const a = JSON.parse(r.anchors || '{}');
      if (!a.ots || (a.ots.bitcoin && a.ots.bitcoin.length && !(a.ots.pending && a.ots.pending.length))) continue;
      const res = await upgradeOts(unb64(a.ots.ots));
      if (res.upgraded) {
        a.ots = { ...a.ots, ots: b64(res.bytes), bitcoin: res.bitcoin, pending: res.pending };
        await env.DB.prepare('UPDATE checkpoints SET anchors = ?2 WHERE day = ?1').bind(r.day, JSON.stringify(a)).run();
        done += res.upgraded;
      }
    }
    return done;
  } catch (e) { console.error('ots upgrade failed', e && e.message); return 0; }
}

// Once a day, on the first activity of the day (no scheduled job needed), fix that day's checkpoint and
// anchor it. waitUntil lets the anchoring finish after the caller has its answer.
export async function ensureDaily(env, ctx) {
  try {
    if (!env.SEAL_PRIVATE_KEY) return;
    const up = upgradePending(env);
    if (ctx && ctx.waitUntil) ctx.waitUntil(up);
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
      // post quantum signatures on the day's checkpoint: ML-DSA, and the hash based SLH-DSA backup when switched on
      let pq = '';
      const ml = pqSealSigner(env), slh = slhSigner(env);
      if (ml) pq += await pqNoteLine(ALG_ML, NAME, ml.secret, ml.pub, cp.body);
      if (slh) pq += await pqNoteLine(ALG_SLH, NAME, slh.secret, slh.pub, cp.body);
      if (pq) await env.DB.prepare('UPDATE checkpoints SET pq = ?2 WHERE day = ?1').bind(day, pq).run();
    })();
    if (ctx && ctx.waitUntil) ctx.waitUntil(job); else await job;
  } catch (e) { console.error('daily checkpoint failed', e && e.message); }
}

export async function dailyList(env) {
  return ((await env.DB.prepare('SELECT day, size, root, anchors, cosigs FROM checkpoints ORDER BY day DESC LIMIT 400').all()).results || []).map((r) => {
    const a = JSON.parse(r.anchors || '{}');
    return { day: r.day, size: r.size, root: r.root, cosigned: (r.cosigs || '').split('\n').filter(Boolean).length, timestamps: (a.tsr || []).map((t) => ({ tsa: t.tsa, genTime: t.genTime })), opentimestamps: a.ots ? (a.ots.bitcoin && a.ots.bitcoin.length ? { status: 'bitcoin', blocks: a.ots.bitcoin } : { status: 'pending' }) : null };
  });
}
export async function daily(env, day) {
  const r = await env.DB.prepare('SELECT * FROM checkpoints WHERE day = ?1').bind(day).first();
  return r ? { ...r, anchors: JSON.parse(r.anchors || '{}') } : null;
}
export { unb64 };

// Writes a seal and its place in the transparency log in one batch. If another seal took the same
// log position at the same moment the batch fails and is tried again against the new tree.
export async function issue(env, jws, insert) {
  for (let i = 0; ; i++) {
    const { index, statements } = await appendStatements(env, jws);
    try { await env.DB.batch([insert(index), ...statements]); return index; }
    catch (e) { if (i >= 4) throw e; }
  }
}

