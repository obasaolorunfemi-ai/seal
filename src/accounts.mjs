// Sign in by emailed code, and the signed cookie that keeps a person signed in.
// Needs AUTH_SECRET (32+ random characters). RESEND_API_KEY and MAIL_FROM send the code.
import { json, readJson, sameSiteJson, clientIp, logEvent } from './http.mjs';
import { init } from './db.mjs';

// __Host- means the browser only accepts and sends it over HTTPS, for exactly this host, with Path=/ and no Domain.
const COOKIE = '__Host-seal_session';
const DAYS = 14, CODE_MIN = 10, MAX_TRIES = 5, CODE_DIGITS = 8;
const enc = new TextEncoder();

const secret = (env) => (env.AUTH_SECRET && env.AUTH_SECRET.length >= 32 ? env.AUTH_SECRET : null);
// AUTH_SECRET_PREV lets a rotated secret keep existing sessions valid until they expire. It only verifies; it never signs.
async function hmac(env, data, which) {
  const s = which === 'prev' ? env.AUTH_SECRET_PREV : secret(env);
  const key = await crypto.subtle.importKey('raw', enc.encode(s), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return [...new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(data)))].map((b) => b.toString(16).padStart(2, '0')).join('');
}
const b64 = (s) => btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64 = (s) => atob(s.replace(/-/g, '+').replace(/_/g, '/'));
function safeEq(a, b) { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; }

export const hmacHex = (env, data) => hmac(env, data);
// Sensitive actions (closing the account, making keys or webhooks) need a sign in from the last 15 minutes, so a stolen
// or left open session cannot do them. The browser is told to ask the person to sign in again.
export const FRESH_MS = 15 * 60 * 1000;
export const isFresh = (user) => !!user && Date.now() - (user.iat || 0) < FRESH_MS;
// If the account has a passkey, the actions that could do lasting harm (making API keys or webhooks, closing the account,
// changing passkeys) need a session made with that passkey. A phisher who relays an emailed code cannot do them.
export async function needStrong(env, user) {
  if (user.pk) return null;
  const n = await env.DB.prepare('SELECT COUNT(*) AS n FROM passkeys WHERE acct = ?1').bind(user.id).first();
  return n && n.n > 0 ? json(401, { error: 'Sign in with your passkey to do this.', passkey: true }) : null;
}
export const reauth = () => json(401, { error: 'For your safety, sign in again to do this.', reauth: true });
export const normaliseEmail = (e) => String(e || '').trim().toLowerCase();
export const validEmail = (e) => e.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(e);
export const maskEmail = (e) => { const [l, d] = e.split('@'); return `${l[0]}***@${d}`; };
export const accountId = async (env, email) => (await hmac(env, 'uid:' + email)).slice(0, 24);

export async function userFrom(request, env) {
  if (!secret(env)) return null;
  const raw = request.headers.get('cookie') || '';
  const m = raw.split(/;\s*/).find((c) => c.startsWith(COOKIE + '='));
  if (!m) return null;
  const [body, sig] = m.slice(COOKIE.length + 1).split('.');
  if (!body || !sig) return null;
  let good = safeEq(sig, await hmac(env, 'sess:' + body));
  if (!good && env.AUTH_SECRET_PREV && env.AUTH_SECRET_PREV.length >= 32) good = safeEq(sig, await hmac(env, 'sess:' + body, 'prev'));
  if (!good) return null;
  try {
    const d = JSON.parse(unb64(body));
    if (!d.u || !d.e || !(d.x > Date.now()) || !Number.isInteger(d.n)) return null;
    // The account must still exist and the session must be from its current epoch. Signing out raises the
    // epoch, so a copied cookie stops working at once, on every device.
    const row = await env.DB.prepare('SELECT epoch FROM accounts WHERE id = ?1').bind(d.u).first();
    if (!row || row.epoch !== d.n) return null;
    return { id: d.u, email: d.e, iat: d.i || 0, pk: d.m === 'pk' };
  } catch { return null; }
}

// method: 'email' for a sign in by emailed code, 'pk' for a passkey. Sensitive actions can ask for the stronger one.
export const cookieFor = async (env, id, email, epoch, method = 'email') => {
  const body = b64(JSON.stringify({ u: id, e: email, n: epoch, m: method, i: Date.now(), x: Date.now() + DAYS * 864e5 }));
  return `${COOKIE}=${body}.${await hmac(env, 'sess:' + body)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${DAYS * 86400}`;
};
export const clearCookie = `${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`;

// per hour counters in D1, one atomic statement
export async function overLimit(env, kind, id, max, windowMs = 3.6e6) {
  const now = Date.now();
  const k = `${kind}:${(await hmac(env, 'rl:' + id)).slice(0, 20)}:${Math.floor(now / windowMs)}`;
  const r = await env.DB.prepare('INSERT INTO rate (k, n, exp) VALUES (?1, 1, ?2) ON CONFLICT(k) DO UPDATE SET n = n + 1 RETURNING n').bind(k, now + windowMs * 2).first();
  if (Math.random() < 0.02) await env.DB.prepare('DELETE FROM rate WHERE exp < ?1').bind(now).run();
  return r.n > max;
}

export async function sendMail(env, email, subject, text, mockKind = 'code', mockCode) {
  if (env.MAIL_MOCK === '1') { (globalThis.__mail = globalThis.__mail || []).push({ email, code: mockCode, subject, kind: mockKind }); return true; }
  if (!env.RESEND_API_KEY || !env.MAIL_FROM) return false;
  try {
    const r = await fetch('https://api.resend.com/emails', {
      method: 'POST', headers: { Authorization: 'Bearer ' + env.RESEND_API_KEY, 'Content-Type': 'application/json' },
      body: JSON.stringify({ from: env.MAIL_FROM, to: [email], subject, text }),
    });
    if (!r.ok) console.error('MAIL SEND FAILED', r.status);
    return r.ok;
  } catch { return false; }
}
const sendCode = (env, email, code) => sendMail(env, email, 'Your Seal code', `Your Seal code is ${code}.\n\nIt works for ${CODE_MIN} minutes and can be used once. If you did not ask for it, you can ignore this email.`, 'code', code);

// Tells the person when a way of signing in was added or removed, so a quiet takeover shows. Only possible when the session
// carries the full address (a sign in by emailed code); a passkey session holds only the partly hidden form. Never fails a request.
export async function notifyAuthChange(env, user, what) {
  if (!user || !validEmail(user.email || '')) return;
  await sendMail(env, user.email, 'A change to your Seal account', `${what}\n\nIf this was you, there is nothing to do. If it was not, sign in and remove it, and write to us through the contact page on extrafemi.com.`, 'notice');
}

export async function handleAuth(request, env, path) {
  if (!secret(env)) return json(503, { error: 'Accounts are not set up yet.' });
  await init(env.DB);
  if (path === '/v1/me') {
    const u = await userFrom(request, env);
    if (!u) return json(401, { error: 'Not signed in.' });
    const n = await env.DB.prepare('SELECT COUNT(*) AS n FROM passkeys WHERE acct = ?1').bind(u.id).first();
    return json(200, { email: u.email, passkeys: n ? n.n : 0, withPasskey: u.pk });
  }
  if (request.method !== 'POST') return json(405, { error: 'Method not allowed.' });
  if (!sameSiteJson(request)) return json(403, { error: 'Not allowed.' });
  const body = await readJson(request);
  if (!body) return json(400, { error: 'Bad request.' });

  if (path === '/v1/auth/request') {
    const email = normaliseEmail(body.email);
    if (!validEmail(email)) return json(400, { error: 'Enter a valid email address.' });
    if ((await overLimit(env, 'mail-ip', clientIp(request), 20)) || (await overLimit(env, 'mail-addr', email, 5))) return json(429, { error: 'Too many codes asked for. Try again in an hour.' });
    // 8 digits is about 26 bits, above the 20 bits ASVS asks of an out of band code. Rejection sampling keeps every code equally likely.
    let n; do { n = crypto.getRandomValues(new Uint32Array(1))[0]; } while (n >= 4e9);
    const code = String(n % 10 ** CODE_DIGITS).padStart(CODE_DIGITS, '0');
    const key = await accountId(env, email);
    await env.DB.prepare('INSERT INTO codes (k, h, exp, tries) VALUES (?1, ?2, ?3, 0) ON CONFLICT(k) DO UPDATE SET h = ?2, exp = ?3, tries = 0')
      .bind(key, await hmac(env, `code:${email}:${code}`), Date.now() + CODE_MIN * 6e4).run();
    return (await sendCode(env, email, code)) ? json(200, { ok: true }) : json(503, { error: 'The email could not be sent. Try again in a moment.' });
  }

  if (path === '/v1/auth/verify') {
    const email = normaliseEmail(body.email);
    const code = String(body.code || '').trim();
    if (!validEmail(email) || !new RegExp(`^\\d{${CODE_DIGITS}}$`).test(code)) return json(400, { error: `Enter the ${CODE_DIGITS} digit code.` });
    if (await overLimit(env, 'verify-ip', clientIp(request), 60)) return json(429, { error: 'Too many tries. Try again in an hour.' });
    const id = await accountId(env, email);
    const rec = await env.DB.prepare('SELECT h, exp, tries FROM codes WHERE k = ?1').bind(id).first();
    if (!rec || rec.exp < Date.now()) { logEvent('login_failed', { why: 'no_code' }); return json(400, { error: 'That code is wrong or has expired.' }); }
    if (rec.tries >= MAX_TRIES) { await env.DB.prepare('DELETE FROM codes WHERE k = ?1').bind(id).run(); logEvent('login_locked', { acct: id }); return json(429, { error: 'Too many wrong codes. Ask for a new code.' }); }
    if (!safeEq(rec.h, await hmac(env, `code:${email}:${code}`))) {
      await env.DB.prepare('UPDATE codes SET tries = tries + 1 WHERE k = ?1').bind(id).run();
      logEvent('login_failed', { why: 'bad_code', acct: id });
      return json(rec.tries + 1 >= MAX_TRIES ? 429 : 400, { error: rec.tries + 1 >= MAX_TRIES ? 'Too many wrong codes. Ask for a new code.' : 'That code is wrong or has expired.' });
    }
    await env.DB.prepare('DELETE FROM codes WHERE k = ?1').bind(id).run();
    // Only a partly hidden address is stored. The full address lives in the signed cookie and in the sign in email.
    await env.DB.prepare('INSERT OR IGNORE INTO accounts (id, email, created) VALUES (?1, ?2, ?3)').bind(id, maskEmail(email), new Date().toISOString()).run();
    const acct = await env.DB.prepare('SELECT epoch FROM accounts WHERE id = ?1').bind(id).first();
    logEvent('login', { acct: id });
    return json(200, { ok: true, email }, { 'Set-Cookie': await cookieFor(env, id, email, acct.epoch) });
  }

  if (path === '/v1/auth/logout') {
    const u = await userFrom(request, env);
    if (u) { await env.DB.prepare('UPDATE accounts SET epoch = epoch + 1 WHERE id = ?1').bind(u.id).run(); logEvent('logout', { acct: u.id }); }
    return json(200, { ok: true }, { 'Set-Cookie': clearCookie });
  }

  if (path === '/v1/account/delete') {
    const u = await userFrom(request, env);
    if (!u) return json(401, { error: 'Not signed in.' });
    if (!isFresh(u)) return reauth();
    const weak = await needStrong(env, u); if (weak) return weak;
    // Seals stay in the registry (others may rely on them) but lose their title and their link to the account.
    logEvent('account_deleted', { acct: u.id });
    await env.DB.batch([
      env.DB.prepare("UPDATE seals SET title = '', acct = '' WHERE acct = ?1").bind(u.id),
      env.DB.prepare('DELETE FROM look_bands WHERE id IN (SELECT id FROM looks WHERE acct = ?1)').bind(u.id),
      env.DB.prepare('DELETE FROM looks WHERE acct = ?1').bind(u.id),
      env.DB.prepare('DELETE FROM domains WHERE acct = ?1').bind(u.id),
      env.DB.prepare('DELETE FROM passkeys WHERE acct = ?1').bind(u.id),
      env.DB.prepare('UPDATE api_keys SET revoked = 1 WHERE acct = ?1').bind(u.id),
      env.DB.prepare('DELETE FROM accounts WHERE id = ?1').bind(u.id),
    ]);
    return json(200, { ok: true }, { 'Set-Cookie': clearCookie });
  }
  return json(404, { error: 'Not found.' });
}
