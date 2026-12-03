// The Extrafemi Seal Worker. Issues seals for Fieldstone, Whetstone, Inkstone and SignSecure,
// keeps a registry of what was issued, publishes the public key, and serves the scan page.
//
//   POST /v1/sign     { id, h }  Authorization: Bearer <product key>   -> the seal
//   POST /v1/revoke   { id }     Authorization: Bearer <product key>
//   GET  /v1/lookup?p=<product>&id=<id>                               -> { registered, h, t, revoked }
//   GET  /.well-known/seal-keys.json                                  -> the public keys
//
// Each product has its own key (a Worker secret named KEY_FIELDSTONE and so on), and the seal says
// which product the key belongs to, so one product cannot issue a seal in another's name. A
// document id is sealed once: asking again with the same content returns the same seal, asking
// with different content is refused.
import { signSeal, PRODUCTS } from '../lib/seal.js';
import KEYS from '../keys.json';

const JSON_H = { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' };
const CORS = { 'Access-Control-Allow-Origin': '*' };
const json = (status, body, extra) => new Response(JSON.stringify(body), { status, headers: { ...JSON_H, ...(extra || {}) } });
const DAILY = (env) => (Number(env.DAILY_SIGN_LIMIT) > 0 ? Number(env.DAILY_SIGN_LIMIT) : 5000);

let ready;
const init = (db) => (ready = ready || db.batch([
  db.prepare('CREATE TABLE IF NOT EXISTS seals (p TEXT NOT NULL, id TEXT NOT NULL, h TEXT NOT NULL, t TEXT NOT NULL, kid TEXT NOT NULL, sig TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (p, id))'),
  db.prepare('CREATE TABLE IF NOT EXISTS usage (day TEXT NOT NULL, p TEXT NOT NULL, n INTEGER NOT NULL, PRIMARY KEY (day, p))'),
]));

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

async function readJson(request) {
  if (!/^application\/json/i.test(request.headers.get('content-type') || '')) return null;
  try { return await request.json(); } catch { return null; }
}

async function sign(request, env) {
  const p = await productFor(request, env);
  if (!p) return json(401, { error: 'Unknown product key.' });
  const body = await readJson(request);
  if (!body || !/^[A-Za-z0-9:_.-]{3,80}$/.test(body.id || '') || !/^[a-f0-9]{64}$/.test(body.h || '')) return json(400, { error: 'Send { id, h } with a 64 character SHA 256 hash.' });
  if (!env.SEAL_PRIVATE_KEY) return json(503, { error: 'Signing is not set up.' });
  const db = env.DB;
  await init(db);

  const row = await db.prepare('SELECT h, t, kid, sig, revoked FROM seals WHERE p = ?1 AND id = ?2').bind(p, body.id).first();
  if (row) {
    if (row.h !== body.h) return json(409, { error: 'This document id was already sealed with different content.' });
    return json(200, { seal: { v: 1, p, id: body.id, h: row.h, t: row.t, kid: row.kid, sig: row.sig } });
  }
  const day = new Date().toISOString().slice(0, 10);
  const used = await db.prepare('INSERT INTO usage (day, p, n) VALUES (?1, ?2, 1) ON CONFLICT(day, p) DO UPDATE SET n = n + 1 RETURNING n').bind(day, p).first();
  if (used.n > DAILY(env)) return json(429, { error: 'Daily sealing limit reached for this product.' });

  const kid = env.ACTIVE_KID || KEYS.keys[KEYS.keys.length - 1].kid;
  const seal = await signSeal({ p, id: body.id, h: body.h, t: new Date().toISOString(), kid }, env.SEAL_PRIVATE_KEY);
  await db.prepare('INSERT INTO seals (p, id, h, t, kid, sig) VALUES (?1, ?2, ?3, ?4, ?5, ?6)').bind(p, seal.id, seal.h, seal.t, seal.kid, seal.sig).run();
  return json(200, { seal });
}

async function revoke(request, env) {
  const p = await productFor(request, env);
  if (!p) return json(401, { error: 'Unknown product key.' });
  const body = await readJson(request);
  if (!body || !/^[A-Za-z0-9:_.-]{3,80}$/.test(body.id || '')) return json(400, { error: 'Send { id }.' });
  await init(env.DB);
  const r = await env.DB.prepare('UPDATE seals SET revoked = 1 WHERE p = ?1 AND id = ?2').bind(p, body.id).run();
  return r.meta && r.meta.changes ? json(200, { ok: true }) : json(404, { error: 'No such seal.' });
}

async function lookup(url, env) {
  const p = url.searchParams.get('p'), id = url.searchParams.get('id');
  if (!PRODUCTS.includes(p) || !/^[A-Za-z0-9:_.-]{3,80}$/.test(id || '')) return json(400, { error: 'Send p and id.' }, CORS);
  await init(env.DB);
  const row = await env.DB.prepare('SELECT h, t, revoked FROM seals WHERE p = ?1 AND id = ?2').bind(p, id).first();
  return json(200, row ? { registered: true, h: row.h, t: row.t, revoked: !!row.revoked } : { registered: false }, CORS);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === '/.well-known/seal-keys.json') return json(200, KEYS, { ...CORS, 'Cache-Control': 'public, max-age=3600' });
    if (url.pathname === '/v1/lookup' && request.method === 'GET') return lookup(url, env);
    if (url.pathname === '/v1/sign' && request.method === 'POST') return sign(request, env);
    if (url.pathname === '/v1/revoke' && request.method === 'POST') return revoke(request, env);
    if (url.pathname.startsWith('/v1/')) return json(404, { error: 'Not found.' });
    return env.ASSETS.fetch(request);
  },
};
