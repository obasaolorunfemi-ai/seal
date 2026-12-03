// API keys for sealing from code, and webhooks that tell your system when seals are made or withdrawn.
// A key is shown once, stored only as a keyed hash, and acts as its account: it can seal and batch seal, nothing else.
import { json, readJson, sameSiteJson, cleanText, logEvent } from './http.mjs';
import { init } from './db.mjs';
import { userFrom, hmacHex, isFresh, reauth, needStrong, notifyAuthChange } from './accounts.mjs';

const BASE32 = 'abcdefghijklmnopqrstuvwxyz234567';
const rand32 = (n) => [...crypto.getRandomValues(new Uint8Array(n))].map((b) => BASE32[b % 32]).join('');
const MAX_KEYS = 5, MAX_HOOKS = 3;
export const EVENTS = ['seal.created', 'batch.created', 'seal.revoked'];

export async function keyAccount(request, env) {
  const m = (request.headers.get('authorization') || '').match(/^Bearer (sk_[a-z2-7]{40})$/);
  if (!m) return null;
  const row = await env.DB.prepare('SELECT k.id AS kid, k.acct, a.email FROM api_keys k JOIN accounts a ON a.id = k.acct WHERE k.hash = ?1 AND k.revoked = 0').bind(await hmacHex(env, 'key:' + m[1])).first();
  if (!row) return null;
  env.DB.prepare('UPDATE api_keys SET last_used = ?2 WHERE id = ?1').bind(row.kid, new Date().toISOString()).run().catch(() => {});
  return { id: row.acct, email: row.email, via: 'key', keyId: row.kid };
}

// Who is calling: an API key, or a signed in browser. Browsers must also pass the same site check on writes.
export async function actor(request, env, { write = false } = {}) {
  await init(env.DB);
  const k = await keyAccount(request, env);
  if (k) return k;
  const u = await userFrom(request, env);
  if (!u) return null;
  if (write && !sameSiteJson(request)) return { forbidden: true };
  return { ...u, via: 'cookie' };
}

export async function handleKeys(request, env, path) {
  await init(env.DB);
  const user = await userFrom(request, env);
  if (!user) return json(401, { error: 'Sign in to manage API keys.' });
  if (request.method === 'GET') {
    const rows = ((await env.DB.prepare('SELECT id, label, created, last_used, revoked FROM api_keys WHERE acct = ?1 ORDER BY created DESC').bind(user.id).all()).results || []);
    return json(200, { keys: rows.map((r) => ({ id: r.id, label: r.label, created: r.created, lastUsed: r.last_used || null, revoked: !!r.revoked })) });
  }
  if (request.method !== 'POST') return json(405, { error: 'Method not allowed.' });
  if (!sameSiteJson(request)) return json(403, { error: 'Not allowed.' });
  const body = await readJson(request);
  if (!body) return json(400, { error: 'Bad request.' });
  if (path === '/v1/keys') {
    if (!isFresh(user)) return reauth();
    { const weak = await needStrong(env, user); if (weak) return weak; }
    const n = (await env.DB.prepare('SELECT COUNT(*) AS n FROM api_keys WHERE acct = ?1 AND revoked = 0').bind(user.id).first()).n;
    if (n >= MAX_KEYS) return json(409, { error: `You can have ${MAX_KEYS} active keys. Revoke one first.` });
    const key = 'sk_' + rand32(40), id = rand32(8);
    await env.DB.prepare('INSERT INTO api_keys (id, acct, hash, label, created) VALUES (?1, ?2, ?3, ?4, ?5)').bind(id, user.id, await hmacHex(env, 'key:' + key), cleanText(body.label, 40) || 'API key', new Date().toISOString()).run();
    logEvent('key_created', { acct: user.id });
    await notifyAuthChange(env, user, 'An API key was made for your Seal account.');
    return json(200, { id, key, note: 'Copy this key now. It is not shown again.' });
  }
  if (path === '/v1/keys/revoke') {
    if (!isFresh(user)) return reauth();
    const r = await env.DB.prepare('UPDATE api_keys SET revoked = 1 WHERE id = ?1 AND acct = ?2').bind(String(body.id || ''), user.id).run();
    return r.meta && r.meta.changes ? json(200, { ok: true }) : json(404, { error: 'No such key.' });
  }
  return json(404, { error: 'Not found.' });
}

// ---- webhooks ----
const BAD_HOST = /^(localhost|.*\.localhost|.*\.local|.*\.internal|.*\.lan|.*\.home\.arpa)$/i;
export function validWebhookUrl(u, env) {
  try {
    const x = new URL(u);
    // local testing only: WEBHOOK_ALLOW_LOCAL=1 lets a developer point a hook at http://localhost:port
    if (env && env.WEBHOOK_ALLOW_LOCAL === '1' && /^localhost$/.test(x.hostname)) return true;
    if (x.protocol !== 'https:' || x.port || x.username || x.password || u.length > 300) return false;
    if (BAD_HOST.test(x.hostname) || /^[\d.]+$/.test(x.hostname) || x.hostname.includes(':') || !x.hostname.includes('.')) return false;
    return true;
  } catch { return false; }
}
const secretFor = async (env, id) => 'whsec_' + (await hmacHex(env, 'wh:' + id)).slice(0, 40);

async function sendOne(env, hook, type, data) {
  const created = Math.floor(Date.now() / 1000);
  const body = JSON.stringify({ id: 'evt_' + rand32(16), type, created, data });
  const sig = await hmacHexWith(await secretFor(env, hook.id), `${created}.${body}`);
  let status = 0;
  for (let attempt = 0; attempt < 2 && !(status >= 200 && status < 300); attempt++) {
    try {
      const r = await fetch(hook.url, { method: 'POST', headers: { 'Content-Type': 'application/json', 'Seal-Signature': `t=${created},v1=${sig}`, 'User-Agent': 'ExtrafemiSeal-Webhook/1' }, body, redirect: 'manual', signal: AbortSignal.timeout(5000) });
      status = r.status;
    } catch { status = 0; }
    if (!(status >= 200 && status < 300) && attempt === 0) await new Promise((r) => setTimeout(r, 1500));
  }
  await env.DB.prepare('INSERT INTO webhook_deliveries (wh, type, status, t) VALUES (?1, ?2, ?3, ?4)').bind(hook.id, type, status, new Date().toISOString()).run();
  await env.DB.prepare('DELETE FROM webhook_deliveries WHERE wh = ?1 AND rowid NOT IN (SELECT rowid FROM webhook_deliveries WHERE wh = ?1 ORDER BY rowid DESC LIMIT 30)').bind(hook.id).run();
  return status;
}
async function hmacHexWith(secret, data) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return [...new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(data)))].map((b) => b.toString(16).padStart(2, '0')).join('');
}

// Tells every active webhook of the account that wants this event. Runs after the response (waitUntil).
export function notify(env, acct, type, data) {
  const job = (async () => {
    const hooks = ((await env.DB.prepare('SELECT id, url, events FROM webhooks WHERE acct = ?1 AND active = 1').bind(acct).all()).results || []).filter((h) => h.events.split(',').includes(type));
    await Promise.all(hooks.map((h) => sendOne(env, h, type, data)));
  })().catch((e) => logEvent('webhook_error', { msg: String(e && e.message).slice(0, 100) }));
  const ctx = globalThis.__ctx;
  if (ctx && ctx.waitUntil) ctx.waitUntil(job);
  return job;
}

export async function handleWebhooks(request, env, path) {
  await init(env.DB);
  const user = await userFrom(request, env);
  if (!user) return json(401, { error: 'Sign in to manage webhooks.' });
  if (request.method === 'GET') {
    const rows = (await env.DB.prepare('SELECT id, url, events, created FROM webhooks WHERE acct = ?1 AND active = 1 ORDER BY created').bind(user.id).all()).results || [];
    const out = [];
    for (const h of rows) {
      const last = await env.DB.prepare('SELECT type, status, t FROM webhook_deliveries WHERE wh = ?1 ORDER BY rowid DESC LIMIT 5').bind(h.id).all();
      out.push({ id: h.id, url: h.url, events: h.events.split(','), created: h.created, recent: last.results || [] });
    }
    return json(200, { webhooks: out, events: EVENTS });
  }
  if (request.method !== 'POST') return json(405, { error: 'Method not allowed.' });
  if (!sameSiteJson(request)) return json(403, { error: 'Not allowed.' });
  const body = await readJson(request);
  if (!body) return json(400, { error: 'Bad request.' });
  if (path === '/v1/webhooks') {
    if (!isFresh(user)) return reauth();
    { const weak = await needStrong(env, user); if (weak) return weak; }
    if (!validWebhookUrl(String(body.url || ''), env)) return json(400, { error: 'Use a public https address with no port, such as https://example.com/hooks/seal.' });
    const events = Array.isArray(body.events) && body.events.length ? body.events.filter((e) => EVENTS.includes(e)) : EVENTS;
    if (!events.length) return json(400, { error: 'Choose at least one event: ' + EVENTS.join(', ') + '.' });
    const n = (await env.DB.prepare('SELECT COUNT(*) AS n FROM webhooks WHERE acct = ?1 AND active = 1').bind(user.id).first()).n;
    if (n >= MAX_HOOKS) return json(409, { error: `You can have ${MAX_HOOKS} webhooks.` });
    const id = rand32(10);
    await env.DB.prepare('INSERT INTO webhooks (id, acct, url, events, created, active) VALUES (?1, ?2, ?3, ?4, ?5, 1)').bind(id, user.id, body.url, [...new Set(events)].join(','), new Date().toISOString()).run();
    return json(200, { id, secret: await secretFor(env, id), note: 'Copy the signing secret now. It is not shown again.' });
  }
  const own = await env.DB.prepare('SELECT id, url FROM webhooks WHERE id = ?1 AND acct = ?2 AND active = 1').bind(String(body.id || ''), user.id).first();
  if (!own) return json(404, { error: 'No such webhook.' });
  if (path === '/v1/webhooks/remove') { await env.DB.prepare('UPDATE webhooks SET active = 0 WHERE id = ?1').bind(own.id).run(); return json(200, { ok: true }); }
  if (path === '/v1/webhooks/test') { const st = await sendOne(env, own, 'ping', { message: 'Hello from Seal.' }); return json(200, { status: st }); }
  return json(404, { error: 'Not found.' });
}
