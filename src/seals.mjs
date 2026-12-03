// Issuing and looking up seals. Two kinds of issuer share one registry:
//   products (Fieldstone, Whetstone, Inkstone, SignSecure) sign in with a product key and seal text they produced;
//   people sign in with their email and seal their own files (the fingerprint is made in the browser, the file never arrives).
import { signSeal, PRODUCTS, VERSION_FILE } from '../lib/seal.js';
import KEYS from '../keys.json';
import { json, readJson, sameSiteJson, cleanText, CORS } from './http.mjs';
import { init } from './db.mjs';
import { userFrom, maskEmail } from './accounts.mjs';

const ID_RE = /^[A-Za-z0-9:_.-]{3,80}$/;
const HASH_RE = /^[a-f0-9]{64}$/;
const FREE_PER_DAY = (env) => (Number(env.USER_DAILY_LIMIT) > 0 ? Number(env.USER_DAILY_LIMIT) : 20);
const PRODUCT_PER_DAY = (env) => (Number(env.DAILY_SIGN_LIMIT) > 0 ? Number(env.DAILY_SIGN_LIMIT) : 5000);
const activeKid = (env) => env.ACTIVE_KID || KEYS.keys[KEYS.keys.length - 1].kid;
const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const newUserId = () => 'S-' + [...crypto.getRandomValues(new Uint8Array(16))].map((b) => BASE32[b % 32]).join('');

async function digest(s) { return new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s))); }
async function productFor(request, env) {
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

const sealOf = (r) => (r.v === 2
  ? { v: 2, p: r.p, id: r.id, h: r.h, t: r.t, kid: r.kid, by: r.by, k: 'file', sig: r.sig }
  : { v: 1, p: r.p, id: r.id, h: r.h, t: r.t, kid: r.kid, sig: r.sig });

async function bumpUsage(env, key, limit) {
  const day = new Date().toISOString().slice(0, 10);
  const r = await env.DB.prepare('INSERT INTO usage (day, p, n) VALUES (?1, ?2, 1) ON CONFLICT(day, p) DO UPDATE SET n = n + 1 RETURNING n').bind(day, key).first();
  return r.n > limit;
}

// The public face of a seal: what a reader may learn. Never the account id or the full email.
export async function publicRecord(env, row) {
  let domains = [];
  if (row.acct) domains = ((await env.DB.prepare('SELECT domain FROM domains WHERE acct = ?1 AND verified IS NOT NULL').bind(row.acct).all()).results || []).map((d) => d.domain);
  const emailDomain = (row.by.split('@')[1] || '').toLowerCase();
  return { registered: true, v: row.v, p: row.p, id: row.id, h: row.h, t: row.t, by: row.by, title: row.title, revoked: !!row.revoked, domains, emailDomainVerified: !!emailDomain && domains.includes(emailDomain) };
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
  const seal = await signSeal({ p, id: body.id, h: body.h, t: new Date().toISOString(), kid: activeKid(env) }, env.SEAL_PRIVATE_KEY);
  await env.DB.prepare("INSERT INTO seals (p, id, h, t, kid, sig, v, k) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, 'payload')").bind(p, seal.id, seal.h, seal.t, seal.kid, seal.sig).run();
  return json(200, { seal });
}

// ---- people ----
export async function userSeal(request, env) {
  const user = await userFrom(request, env);
  if (!user) return json(401, { error: 'Sign in to seal a file.' });
  if (!sameSiteJson(request)) return json(403, { error: 'Not allowed.' });
  const body = await readJson(request);
  if (!body || !HASH_RE.test(body.h || '')) return json(400, { error: 'Send { h } with the 64 character SHA 256 fingerprint of the file.' });
  if (!env.SEAL_PRIVATE_KEY) return json(503, { error: 'Signing is not set up.' });
  await init(env.DB);
  const title = cleanText(body.title, 80);
  const existing = await env.DB.prepare("SELECT * FROM seals WHERE acct = ?1 AND h = ?2 AND p = 'user' AND revoked = 0").bind(user.id, body.h).first();
  if (existing) return json(200, { seal: sealOf(existing), again: true });
  if (await bumpUsage(env, 'acct:' + user.id, FREE_PER_DAY(env))) return json(429, { error: `You can make ${FREE_PER_DAY(env)} seals a day. Try again tomorrow.` });
  const seal = await signSeal({ v: VERSION_FILE, p: 'user', id: newUserId(), h: body.h, t: new Date().toISOString(), kid: activeKid(env), by: maskEmail(user.email) }, env.SEAL_PRIVATE_KEY);
  await env.DB.prepare("INSERT INTO seals (p, id, h, t, kid, sig, v, by, k, title, acct) VALUES ('user', ?1, ?2, ?3, ?4, ?5, 2, ?6, 'file', ?7, ?8)")
    .bind(seal.id, seal.h, seal.t, seal.kid, seal.sig, seal.by, title, user.id).run();
  return json(200, { seal, title });
}

export async function mine(request, env) {
  const user = await userFrom(request, env);
  if (!user) return json(401, { error: 'Not signed in.' });
  await init(env.DB);
  const rows = ((await env.DB.prepare("SELECT id, h, t, title, revoked FROM seals WHERE acct = ?1 AND p = 'user' ORDER BY t DESC LIMIT 200").bind(user.id).all()).results || [])
    .map((r) => ({ id: r.id, h: r.h, t: r.t, title: r.title, revoked: !!r.revoked }));
  const used = await env.DB.prepare('SELECT n FROM usage WHERE day = ?1 AND p = ?2').bind(new Date().toISOString().slice(0, 10), 'acct:' + user.id).first();
  return json(200, { email: user.email, seals: rows, today: used ? used.n : 0, limit: FREE_PER_DAY(env) });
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
  return r.meta && r.meta.changes ? json(200, { ok: true }) : json(404, { error: 'No such seal.' });
}

// ---- reading (public) ----
export async function lookup(url, env) {
  const p = url.searchParams.get('p'), id = url.searchParams.get('id');
  if (!(PRODUCTS.includes(p) || p === 'user') || !ID_RE.test(id || '')) return json(400, { error: 'Send p and id.' }, CORS);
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
