// Issuing and looking up seals. Two kinds of issuer share one registry:
//   products (Fieldstone, Whetstone, Inkstone, SignSecure, TouchStone) sign in with a product key and seal text they produced;
//   people sign in with their email and seal their own files (the fingerprint is made in the browser, the file never arrives).
import { signSeal3, sealFromJws, PRODUCTS, SYSTEM } from '../lib/seal.js';
import { issue, ensureDaily } from './log.mjs';
import { activeSealKid, pqFor } from './keys.mjs';
import { json, readJson, sameSiteJson, cleanText, CORS, JSON_H } from './http.mjs';
import { init } from './db.mjs';
import { userFrom, maskEmail } from './accounts.mjs';
import { actor, notify } from './apikeys.mjs';
import { buildBatch } from '../lib/batch.js';
import { cleanLook, saveLook } from './alike.mjs';
import { dailyLimitFor, spike, raiseAlert, SPIKE_PER_HOUR } from './abuse.mjs';
import { dailyMaintenance } from './maintenance.mjs';

const ID_RE = /^[A-Za-z0-9:_.-]{3,80}$/;
const HASH_RE = /^[a-f0-9]{64}$/;
const FREE_PER_DAY = (env) => (Number(env.USER_DAILY_LIMIT) > 0 ? Number(env.USER_DAILY_LIMIT) : 20);
const NETWORK_PER_DAY = (env) => (Number(env.DAILY_NETWORK_LIMIT) > 0 ? Number(env.DAILY_NETWORK_LIMIT) : 20000);
const PRODUCT_PER_DAY = (env) => (Number(env.DAILY_SIGN_LIMIT) > 0 ? Number(env.DAILY_SIGN_LIMIT) : 5000);
const activeKid = (env) => activeSealKid(env);
const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const newUserId = () => 'S-' + [...crypto.getRandomValues(new Uint8Array(16))].map((b) => BASE32[b % 32]).join('');

async function digest(s) { return new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s))); }
export async function productFor(request, env) {
  const m = (request.headers.get('authorization') || '').match(/^Bearer (.+)$/);
  if (!m) return null;
  const given = await digest(m[1]);
  let found = null;
  for (const p of PRODUCTS) {
    const want = env['KEY_' + p.toUpperCase()];
    if (!want) continue;
    const w = await digest(want);
    let diff = 0;
    for (let i = 0; i < w.length; i++) diff |= w[i] ^ given[i];
    if (diff === 0) found = p;
  }
  return found;
}

const withPq = (seal, pq) => (pq ? { ...seal, pq } : seal);

const sealOf = (r) => (r.jws
  ? withPq(sealFromJws(r.jws), r.pq)
  : r.v === 2
    ? { v: 2, p: r.p, id: r.id, h: r.h, t: r.t, kid: r.kid, by: r.by, k: 'file', sig: r.sig }
    : { v: 1, p: r.p, id: r.id, h: r.h, t: r.t, kid: r.kid, sig: r.sig });

// After every seal: fix the day's checkpoint if it is the day's first, and do the day's housekeeping.
async function afterIssue(env) {
  await ensureDaily(env, globalThis.__ctx);
  const up = dailyMaintenance(env);
  if (globalThis.__ctx && globalThis.__ctx.waitUntil) globalThis.__ctx.waitUntil(up); else await up;
}

// A person's daily allowance is lower while the account is new. An account that reaches it raises one alert.
async function overDaily(env, user) {
  const limit = await dailyLimitFor(env, user.id, FREE_PER_DAY(env));
  const over = await bumpUsage(env, 'acct:' + user.id, limit);
  if (over) {
    const n = await env.DB.prepare('SELECT n FROM usage WHERE day = ?1 AND p = ?2').bind(new Date().toISOString().slice(0, 10), 'acct:' + user.id).first();
    if (n && n.n === limit + 1) await raiseAlert(env, 'limit', user.id.slice(0, 12));
  }
  return over ? limit : 0;
}

export async function bumpUsage(env, key, limit) {
  const day = new Date().toISOString().slice(0, 10);
  const r = await env.DB.prepare('INSERT INTO usage (day, p, n) VALUES (?1, ?2, 1) ON CONFLICT(day, p) DO UPDATE SET n = n + 1 RETURNING n').bind(day, key).first();
  return r.n > limit;
}

// When was this log entry first covered by a daily checkpoint that Bitcoin has confirmed? Hash based evidence only: it does not
// depend on any signature algorithm, so it still means something if the algorithms behind seals and time stamp authorities are
// ever broken. The checkpoint is made on its day; Bitcoin confirmation comes later, so the bound `at` is the end of the next day.
async function anchoredFor(env, logIdx) {
  if (!(logIdx >= 0)) return null;
  const r = await env.DB.prepare('SELECT day, size, anchors FROM checkpoints WHERE size > ?1 ORDER BY size ASC LIMIT 1').bind(logIdx).first();
  if (!r) return null;
  let a = {}; try { a = JSON.parse(r.anchors || '{}'); } catch { /* none */ }
  const tsa = (a.tsr || []).map((t) => t.genTime).filter(Boolean).sort()[0] || null;
  const bitcoin = !!(a.ots && a.ots.bitcoin && a.ots.bitcoin.length);
  return { day: r.day, via: bitcoin ? 'bitcoin' : 'pending', at: bitcoin ? new Date(Date.parse(r.day + 'T00:00:00Z') + 2 * 864e5 - 1000).toISOString() : null, tsa };
}

// The public face of a seal: what a reader may learn. Never the account id, the full email, or the title: the title is the sealer's own
// note, and seal ids are listed in the public log, so anything shown by id can be read by anyone.
export async function publicRecord(env, row) {
  let domains = [], sealerSince, sealerNew;
  if (row.acct) {
    const a = await env.DB.prepare('SELECT created FROM accounts WHERE id = ?1').bind(row.acct).first();
    if (a && a.created) { sealerSince = a.created.slice(0, 7); sealerNew = Date.now() - Date.parse(a.created) < 30 * 864e5; }
  }
  if (row.acct) domains = ((await env.DB.prepare('SELECT domain FROM domains WHERE acct = ?1 AND verified IS NOT NULL').bind(row.acct).all()).results || []).map((d) => d.domain);
  const emailDomain = (row.by.split('@')[1] || '').toLowerCase();
  return { registered: true, k: row.k, n: row.n || undefined, v: row.jws ? 3 : row.v, log: row.log_idx >= 0 ? { index: row.log_idx } : null, p: row.p, id: row.id, h: row.h, t: row.t, by: row.by, revoked: !!row.revoked, domains, emailDomainVerified: !!emailDomain && domains.includes(emailDomain), sealerSince, sealerNew, pq: !!row.pq, anchored: await anchoredFor(env, row.log_idx) };
}

// ---- products ----
export async function productSign(request, env) {
  const p = await productFor(request, env);
  if (!p) return json(401, { error: 'Unknown product key.' });
  const body = await readJson(request);
  if (!body || !ID_RE.test(body.id || '') || !HASH_RE.test(body.h || '')) return json(400, { error: 'Send { id, h } with a 64 character SHA 256 hash.' });
  if (!env.SEAL_PRIVATE_KEY) return json(503, { error: 'Signing is not set up.' });
  await init(env.DB);
  const row = await env.DB.prepare('SELECT * FROM seals WHERE p = ?1 AND id = ?2').bind(p, body.id).first();
  if (row) return row.h !== body.h ? json(409, { error: 'This document id was already sealed with different content.' }) : json(200, { seal: sealOf(row) });
  if (await bumpUsage(env, p, PRODUCT_PER_DAY(env))) return json(429, { error: 'Daily sealing limit reached for this product.' });
  await spike(env, 'product:' + p, SPIKE_PER_HOUR(env));
  const t = new Date().toISOString(), kid = activeKid(env);
  // k 'file': the hash is of a file's own bytes (the product holds the bytes, so the seal binds the whole PDF).
  // k 'payload' (the default): the hash is of text the product hides in its document.
  const k = body.k === 'file' ? 'file' : 'payload';
  const jws = await signSeal3({ p, id: body.id, h: body.h, t, kid, k }, env.SEAL_PRIVATE_KEY);
  const pq = pqFor(env, jws);
  const idx = await issue(env, jws, (i) => env.DB.prepare("INSERT INTO seals (p, id, h, t, kid, sig, v, k, jws, log_idx, pq) VALUES (?1, ?2, ?3, ?4, ?5, '', 3, ?6, ?7, ?8, ?9)").bind(p, body.id, body.h, t, kid, k, jws, i, pq));
  await afterIssue(env);
  return json(200, { seal: withPq(sealFromJws(jws), pq), log: { index: idx } });
}

// A network fingerprint, for a product that wants to know whether two people sat on the same network, or one person changed network, without keeping an
// address. The product sends the address it saw; Seal hands back a keyed hash of the network (IPv4 /24, IPv6 /48, so one phone moving between towers on a
// carrier usually stays the same) and keeps nothing. The key comes from the product's own key and its name, so hashes compare only within one product and
// cannot be matched back to an address by anyone who lacks that key.
export function networkPrefix(ip) {
  const v = String(ip || '').trim();
  const four = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(v);
  if (four) { const o = four.slice(1).map(Number); return o.every((n) => n <= 255) ? o.slice(0, 3).join('.') + '.0/24' : null; }
  if (!v.includes(':') || !/^[0-9a-fA-F:.]+$/.test(v)) return null;
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(v);
  if (mapped) return networkPrefix(mapped[1]);
  const [head, tail] = v.split('::');
  if (v.split('::').length > 2) return null;
  const a = head ? head.split(':') : [], b = tail === undefined ? [] : tail ? tail.split(':') : [];
  if (tail === undefined ? a.length !== 8 : a.length + b.length > 7) return null;
  const groups = tail === undefined ? a : [...a, ...Array(8 - a.length - b.length).fill('0'), ...b];
  if (!groups.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g))) return null;
  return groups.slice(0, 3).map((g) => g.toLowerCase().padStart(4, '0')).join(':') + '::/48';
}

export async function productNetwork(request, env) {
  const p = await productFor(request, env);
  if (!p) return json(401, { error: 'Unknown product key.' });
  const body = await readJson(request);
  const net = networkPrefix(body && body.ip);
  if (!net) return json(400, { error: 'Send { ip } with an IPv4 or IPv6 address, and optionally { c } with a two letter country.' });
  await init(env.DB);
  if (await bumpUsage(env, 'net:' + p, NETWORK_PER_DAY(env))) return json(429, { error: 'Daily network limit reached for this product.' });
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode('seal-network|' + p + '|' + env['KEY_' + p.toUpperCase()]), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(net)));
  const n = [...mac.slice(0, 16)].map((x) => x.toString(16).padStart(2, '0')).join('');
  const c = typeof body.c === 'string' && /^[A-Z]{2}$/.test(body.c) ? body.c : undefined;
  return json(200, { n, ...(c ? { c } : {}) });
}

// ---- people ----
// Reserves a seal id for an hour, so it can be printed (as a QR code) on a file before the file is fingerprinted and sealed.
export async function reserveId(request, env) {
  const user = await actor(request, env, { write: true });
  if (!user) return json(401, { error: 'Sign in, or send an API key.' });
  if (user.forbidden) return json(403, { error: 'Not allowed.' });
  await init(env.DB);
  if (await bumpUsage(env, 'rsv:' + user.id, 200)) return json(429, { error: 'Too many ids reserved today.' });
  const id = newUserId();
  await env.DB.prepare('INSERT INTO reserved (id, acct, exp) VALUES (?1, ?2, ?3)').bind(id, user.id, Date.now() + 3.6e6).run();
  if (Math.random() < 0.05) await env.DB.prepare('DELETE FROM reserved WHERE exp < ?1').bind(Date.now()).run();
  return json(200, { id, expires: new Date(Date.now() + 3.6e6).toISOString() });
}

export async function userSeal(request, env) {
  const user = await actor(request, env, { write: true });
  if (!user) return json(401, { error: 'Sign in, or send an API key, to seal a file.' });
  if (user.forbidden) return json(403, { error: 'Not allowed.' });
  const body = await readJson(request);
  if (!body || !HASH_RE.test(body.h || '')) return json(400, { error: 'Send { h } with the 64 character SHA 256 fingerprint of the file.' });
  if (!env.SEAL_PRIVATE_KEY) return json(503, { error: 'Signing is not set up.' });
  await init(env.DB);
  const title = cleanText(body.title, 80);
  const existing = await env.DB.prepare("SELECT * FROM seals WHERE acct = ?1 AND h = ?2 AND p = 'user' AND revoked = 0").bind(user.id, body.h).first();
  const look = cleanLook(body.look);
  if (existing) {
    if (look) await saveLook(env, existing.id, user.id, look);
    return json(200, { seal: sealOf(existing), again: true });
  }
  { const over = await overDaily(env, user); if (over) return json(429, { error: `You can make ${over} seals a day${over < FREE_PER_DAY(env) ? ' while your account is new' : ''}. Try again tomorrow.` }); }
  let id = newUserId();
  if (body.id !== undefined) {
    // an id reserved earlier (it is printed on the file), by this account, still in date
    const rsv = /^S-[A-Z2-7]{16}$/.test(String(body.id)) ? await env.DB.prepare('SELECT acct, exp FROM reserved WHERE id = ?1').bind(body.id).first() : null;
    if (!rsv || rsv.acct !== user.id || rsv.exp < Date.now()) return json(400, { error: 'That seal id was not reserved by you, or has expired. Reserve a new one.' });
    id = body.id;
    await env.DB.prepare('DELETE FROM reserved WHERE id = ?1').bind(id).run();
  }
  const t = new Date().toISOString(), kid = activeKid(env), by = maskEmail(user.email);
  const jws = await signSeal3({ p: 'user', id, h: body.h, t, kid, by, k: 'file' }, env.SEAL_PRIVATE_KEY);
  const pq = pqFor(env, jws);
  const idx = await issue(env, jws, (i) => env.DB.prepare("INSERT INTO seals (p, id, h, t, kid, sig, v, by, k, title, acct, jws, log_idx, pq) VALUES ('user', ?1, ?2, ?3, ?4, '', 3, ?5, 'file', ?6, ?7, ?8, ?9, ?10)")
    .bind(id, body.h, t, kid, by, title, user.id, jws, i, pq));
  if (look) await saveLook(env, id, user.id, look);
  await afterIssue(env);
  notify(env, user.id, 'seal.created', { seal: withPq(sealFromJws(jws), pq), title, log: { index: idx } });
  return json(200, { seal: withPq(sealFromJws(jws), pq), title, log: { index: idx } });
}

// One seal over many items: the seal's fingerprint is the Merkle root of the items' fingerprints, and each item
// gets a receipt (its proof). Items are { h: <64 hex fingerprint>, ref?: <your own label> }.
const BATCH_MAX = (env) => (Number(env.BATCH_MAX) > 0 ? Number(env.BATCH_MAX) : 256);
export async function batchSeal(request, env) {
  const user = await actor(request, env, { write: true });
  if (!user) return json(401, { error: 'Sign in, or send an API key, to seal a batch.' });
  if (user.forbidden) return json(403, { error: 'Not allowed.' });
  const body = await readJson(request, 1024 * 1024);
  const items = body && body.items;
  if (!Array.isArray(items) || !items.length) return json(400, { error: 'Send { items: [{ h, ref? }, ...] }.' });
  if (items.length > BATCH_MAX(env)) return json(413, { error: `A batch can hold ${BATCH_MAX(env)} items. Split it into several batches.` });
  const hs = [], refs = [];
  for (const it of items) {
    const h = String((it && it.h) || '').toLowerCase();
    if (!HASH_RE.test(h)) return json(400, { error: 'Every item needs h, a 64 character SHA 256 fingerprint.' });
    hs.push(h); refs.push(cleanText(it.ref, 64));
  }
  if (!env.SEAL_PRIVATE_KEY) return json(503, { error: 'Signing is not set up.' });
  await init(env.DB);
  { const over = await overDaily(env, user); if (over) return json(429, { error: `You can make ${over} seals a day${over < FREE_PER_DAY(env) ? ' while your account is new' : ''}. A batch counts as one.` }); }
  const { root, receipts } = await buildBatch(hs);
  const id = 'B-' + [...crypto.getRandomValues(new Uint8Array(16))].map((b) => BASE32[b % 32]).join('');
  const t = new Date().toISOString(), kid = activeKid(env), by = maskEmail(user.email), title = cleanText(body.title, 80);
  const jws = await signSeal3({ p: 'user', id, h: root, t, kid, by, k: 'batch', n: hs.length }, env.SEAL_PRIVATE_KEY);
  const pq = pqFor(env, jws);
  const idx = await issue(env, jws, (i) => env.DB.prepare("INSERT INTO seals (p, id, h, t, kid, sig, v, by, k, title, acct, jws, log_idx, n, pq) VALUES ('user', ?1, ?2, ?3, ?4, '', 3, ?5, 'batch', ?6, ?7, ?8, ?9, ?10, ?11)")
    .bind(id, root, t, kid, by, title, user.id, jws, i, hs.length, pq));
  await afterIssue(env);
  const seal = withPq(sealFromJws(jws), pq);
  notify(env, user.id, 'batch.created', { seal, count: hs.length, title, log: { index: idx } });
  return json(200, { seal, root, count: hs.length, log: { index: idx }, receipts: receipts.map((r, i) => ({ seal: jws, index: r.index, size: hs.length, ref: refs[i], h: r.h, path: r.path })) });
}

export async function mine(request, env) {
  const user = await userFrom(request, env);
  if (!user) return json(401, { error: 'Not signed in.' });
  await init(env.DB);
  // newest first, 100 at a time; before= is the time of the oldest one already shown
  const before = (new URL(request.url).searchParams.get('before') || '').slice(0, 40);
  const rows = ((await env.DB.prepare("SELECT id, h, t, title, revoked, k, n, log_idx, EXISTS(SELECT 1 FROM looks l WHERE l.id = seals.id) AS pic FROM seals WHERE acct = ?1 AND p = 'user' AND (?2 = '' OR t < ?2) ORDER BY t DESC LIMIT 101").bind(user.id, before).all()).results || [])
    .map((r) => ({ id: r.id, h: r.h, t: r.t, title: r.title, revoked: !!r.revoked, k: r.k, n: r.n || undefined, line: r.log_idx >= 0 ? r.log_idx + 1 : null, picture: !!r.pic }));
  const more = rows.length > 100;
  rows.length = Math.min(rows.length, 100);
  const used = await env.DB.prepare('SELECT n FROM usage WHERE day = ?1 AND p = ?2').bind(new Date().toISOString().slice(0, 10), 'acct:' + user.id).first();
  return json(200, { email: user.email, seals: rows, more, today: used ? used.n : 0, limit: await dailyLimitFor(env, user.id, FREE_PER_DAY(env)) });
}

// Everything we hold about the signed in account, as a file. (ASVS V8.3.2: people can export their data.)
export async function exportData(request, env) {
  const user = await userFrom(request, env);
  if (!user) return json(401, { error: 'Not signed in.' });
  await init(env.DB);
  const q = async (sql) => (await env.DB.prepare(sql).bind(user.id).all()).results || [];
  const data = {
    exportedAt: new Date().toISOString(),
    account: { id: user.id, email: user.email, note: 'Only a partly hidden form of your address is stored on our side; the full address is in your sign in cookie.' },
    seals: (await q("SELECT p, id, h, t, title, k, n, revoked, log_idx AS logIndex FROM seals WHERE acct = ?1 ORDER BY t")).map((r) => ({ ...r, revoked: !!r.revoked })),
    domains: await q('SELECT domain, verified FROM domains WHERE acct = ?1'),
    apiKeys: await q('SELECT id, label, created, last_used AS lastUsed, revoked FROM api_keys WHERE acct = ?1'),
    webhooks: await q('SELECT id, url, events, created FROM webhooks WHERE acct = ?1 AND active = 1'),
    passkeys: await q('SELECT label, created, last_used AS lastUsed FROM passkeys WHERE acct = ?1'),
    pictureCodes: await q('SELECT id, look AS code FROM looks WHERE acct = ?1'),
  };
  return new Response(JSON.stringify(data, null, 2), { headers: { ...JSON_H, 'Content-Disposition': 'attachment; filename="seal-my-data.json"' } });
}

export async function revoke(request, env) {
  const body = await readJson(request);
  if (!body || !ID_RE.test(body.id || '')) return json(400, { error: 'Send { id }.' });
  await init(env.DB);
  const p = await productFor(request, env);
  if (p) {
    const r = await env.DB.prepare('UPDATE seals SET revoked = 1 WHERE p = ?1 AND id = ?2').bind(p, body.id).run();
    return r.meta && r.meta.changes ? json(200, { ok: true }) : json(404, { error: 'No such seal.' });
  }
  const user = await userFrom(request, env);
  if (!user) return json(401, { error: 'Not signed in.' });
  if (!sameSiteJson(request)) return json(403, { error: 'Not allowed.' });
  const r = await env.DB.prepare("UPDATE seals SET revoked = 1 WHERE p = 'user' AND id = ?1 AND acct = ?2").bind(body.id, user.id).run();
  if (r.meta && r.meta.changes) { notify(env, user.id, 'seal.revoked', { id: body.id }); return json(200, { ok: true }); }
  return json(404, { error: 'No such seal.' });
}

// ---- reading (public) ----
const EVERY = [...PRODUCTS, ...SYSTEM, 'user'].map((p) => `'${p}'`).join(', ');

// GET /v1/log/search?q= . Answers with what the log page shows and nothing more: the line, the long number and the time.
export async function logSearch(url, env) {
  if (url.searchParams.has('from')) return logDay(url, env);
  const q = (url.searchParams.get('q') || '').replace(/\s+/g, '').slice(0, 80);
  const hex = q.toLowerCase(), where = [], args = [];
  const ask = (v) => { args.push(v); return '?' + args.length; };
  if (/^[1-9]\d{0,8}$/.test(q)) where.push(`log_idx = ${ask(Number(q) - 1)}`);
  if (/^[a-f0-9]{6,64}$/.test(hex)) where.push(`(h >= ${ask(hex)} AND h < ${ask(hex + 'g')})`);
  else if (!where.length && ID_RE.test(q)) where.push(`(p IN (${EVERY}) AND id IN (${ask(q)}, ${ask(q.toUpperCase())}))`);
  if (!where.length) return json(400, { error: 'Type a line number, a seal number, or at least six characters of a long number.' }, CORS);
  await init(env.DB);
  const rows = (await env.DB.prepare(`SELECT log_idx, h, t FROM seals WHERE log_idx >= 0 AND (${where.join(' OR ')}) ORDER BY log_idx DESC LIMIT 25`).bind(...args).all()).results || [];
  return json(200, { matches: rows.map((r) => ({ index: r.log_idx, h: r.h, t: r.t })) }, CORS);
}

// The seals made between two times, newest first. The page sends the start and end of a day as the reader's clock
// has it, so a day means their day. before= is the oldest line already shown.
async function logDay(url, env) {
  const from = new Date(url.searchParams.get('from') || ''), to = new Date(url.searchParams.get('to') || '');
  const before = Number(url.searchParams.get('before') ?? -1);
  if (!(to - from > 0 && to - from <= 2 * 864e5) || !Number.isInteger(before)) return json(400, { error: 'Choose a day.' }, CORS);
  await init(env.DB);
  const rows = (await env.DB.prepare('SELECT log_idx, h, t FROM seals WHERE t >= ?1 AND t < ?2 AND log_idx >= 0 AND (?3 < 0 OR log_idx < ?3) ORDER BY log_idx DESC LIMIT 26')
    .bind(from.toISOString(), to.toISOString(), before).all()).results || [];
  return json(200, { matches: rows.slice(0, 25).map((r) => ({ index: r.log_idx, h: r.h, t: r.t })), more: rows.length > 25 }, CORS);
}

// How many seals went into the log on each of the last fourteen days: the line on the public log page.
export async function logActivity(env) {
  await init(env.DB);
  const day = (back) => new Date(Date.now() - back * 864e5).toISOString().slice(0, 10);
  const rows = (await env.DB.prepare('SELECT substr(t, 1, 10) AS day, COUNT(*) AS n FROM seals WHERE t >= ?1 AND log_idx >= 0 GROUP BY day').bind(day(13)).all()).results || [];
  const by = new Map(rows.map((r) => [r.day, r.n]));
  return json(200, { days: Array.from({ length: 14 }, (_, i) => ({ day: day(13 - i), n: by.get(day(13 - i)) || 0 })) }, { ...CORS, 'Cache-Control': 'public, max-age=300' });
}

export async function lookup(url, env) {
  const p = url.searchParams.get('p'), id = url.searchParams.get('id');
  if (!(PRODUCTS.includes(p) || SYSTEM.includes(p) || p === 'user') || !ID_RE.test(id || '')) return json(400, { error: 'Send p and id.' }, CORS);
  await init(env.DB);
  const row = await env.DB.prepare('SELECT * FROM seals WHERE p = ?1 AND id = ?2').bind(p, id).first();
  return json(200, row ? await publicRecord(env, row) : { registered: false }, CORS);
}

export async function byHash(url, env) {
  const h = (url.searchParams.get('h') || '').toLowerCase();
  if (!HASH_RE.test(h)) return json(400, { error: 'Send h, a 64 character SHA 256 hash.' }, CORS);
  await init(env.DB);
  const rows = (await env.DB.prepare('SELECT * FROM seals WHERE h = ?1 ORDER BY t LIMIT 20').bind(h).all()).results || [];
  return json(200, { seals: await Promise.all(rows.map((r) => publicRecord(env, r))) }, CORS);
}
