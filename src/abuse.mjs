// Abuse controls, from what recent incidents showed: signing services get used to launder trust, issued but unused
// credentials are targets, and a spike is the first sign something is wrong. Everything here is cheap, and none of it
// blocks a person who is behaving normally.
//   - New accounts get a low daily allowance for their first days.
//   - A spike on a product key, or an account hitting its limit, raises an alert the status monitor picks up.
//   - Anyone can report a seal, and the operator can withdraw it.
import { notify } from './apikeys.mjs';
import { json, readJson, sameSiteJson, cleanText, clientIp, logEvent } from './http.mjs';
import { init } from './db.mjs';
import { overLimit } from './accounts.mjs';

const num = (v, d) => (Number.isFinite(Number(v)) && v !== undefined && v !== '' ? Number(v) : d);

// The allowance for an account: its normal daily limit, or less while it is new. Pure, so it is easy to test.
export function allowance(env, createdIso, now, base) {
  const days = num(env.NEW_ACCOUNT_DAYS, 3);
  const low = num(env.NEW_ACCOUNT_LIMIT, 5);
  if (days > 0 && createdIso) {
    const t = Date.parse(createdIso);
    if (Number.isFinite(t) && now - t < days * 864e5) return Math.min(base, low);
  }
  return base;
}
export async function dailyLimitFor(env, acctId, base) {
  const row = await env.DB.prepare('SELECT created FROM accounts WHERE id = ?1').bind(acctId).first();
  return allowance(env, row && row.created, Date.now(), base);
}

export async function raiseAlert(env, kind, who) {
  try {
    await env.DB.prepare('INSERT INTO alerts (t, ts, kind, who) VALUES (?1, ?2, ?3, ?4)').bind(new Date().toISOString(), Date.now(), kind, String(who).slice(0, 40)).run();
    logEvent('alert', { kind, who: String(who).slice(0, 40) });
  } catch { /* an alert must never fail a request */ }
}

// Counts seals per hour for one issuer and raises one alert when it crosses the line. It never refuses anything.
export async function spike(env, key, max) {
  const hour = new Date().toISOString().slice(0, 13);
  const r = await env.DB.prepare('INSERT INTO usage (day, p, n) VALUES (?1, ?2, 1) ON CONFLICT(day, p) DO UPDATE SET n = n + 1 RETURNING n').bind(hour, 'hr:' + key).first();
  if (r.n === max + 1) await raiseAlert(env, 'spike', key);
}
export const SPIKE_PER_HOUR = (env) => num(env.SPIKE_PER_HOUR, 1000);

// Alerts in the last hour, for the status monitor.
export async function recentAlerts(env, windowMs = 3.6e6) {
  const r = await env.DB.prepare('SELECT COUNT(*) AS n FROM alerts WHERE ts > ?1').bind(Date.now() - windowMs).first();
  return r ? r.n : 0;
}

// ---- reports ----
export async function report(request, env) {
  if (!sameSiteJson(request)) return json(403, { error: 'Not allowed.' });
  const body = await readJson(request);
  if (!body) return json(400, { error: 'Bad request.' });
  const p = String(body.p || 'user'), sid = String(body.id || '');
  const reason = cleanText(body.reason, 1000), contact = cleanText(body.contact, 120);
  if (!/^[a-z]{3,12}$/.test(p) || !/^[A-Za-z0-9:_.-]{3,80}$/.test(sid)) return json(400, { error: 'Send the seal id.' });
  if (reason.length < 10) return json(400, { error: 'Tell us what is wrong, in a sentence or two.' });
  await init(env.DB);
  if (await overLimit(env, 'report-ip', clientIp(request), num(env.REPORT_PER_HOUR, 5))) return json(429, { error: 'Too many reports from this connection. Try again in an hour.' });
  const exists = await env.DB.prepare('SELECT 1 AS x FROM seals WHERE p = ?1 AND id = ?2').bind(p, sid).first();
  if (!exists) return json(404, { error: 'No such seal.' });
  await env.DB.prepare('INSERT INTO reports (p, sid, reason, contact, t) VALUES (?1, ?2, ?3, ?4, ?5)').bind(p, sid, reason, contact, new Date().toISOString()).run();
  await raiseAlert(env, 'report', `${p}:${sid}`);
  return json(200, { ok: true, note: 'Thank you. We read every report.' });
}

// ---- operator takedown: Authorization: Bearer <ADMIN_KEY>. Only the operator holds ADMIN_KEY. ----
async function digest(s) { return new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s))); }
export async function adminRevoke(request, env) {
  if (!env.ADMIN_KEY || env.ADMIN_KEY.length < 24) return json(404, { error: 'Not found.' });
  const m = (request.headers.get('authorization') || '').match(/^Bearer (.+)$/);
  const a = await digest(m ? m[1] : ''), b = await digest(env.ADMIN_KEY);
  let d = 0; for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  if (!m || d !== 0) { logEvent('admin_denied', {}); return json(401, { error: 'Unauthorised.' }); }
  const body = await readJson(request);
  if (!body || !/^[a-z]{3,12}$/.test(String(body.p || '')) || !/^[A-Za-z0-9:_.-]{3,80}$/.test(String(body.id || ''))) return json(400, { error: 'Send { p, id, reason }.' });
  await init(env.DB);
  const r = await env.DB.prepare('UPDATE seals SET revoked = 1 WHERE p = ?1 AND id = ?2').bind(body.p, body.id).run();
  logEvent('admin_revoke', { p: body.p, id: body.id, reason: cleanText(body.reason, 200) });
  // the account that made the seal is told, if it asked to be
  if (r.meta && r.meta.changes && body.p === 'user') {
    const row = await env.DB.prepare("SELECT acct FROM seals WHERE p = 'user' AND id = ?1").bind(body.id).first();
    if (row && row.acct) notify(env, row.acct, 'seal.revoked', { id: body.id });
  }
  return r.meta && r.meta.changes ? json(200, { ok: true }) : json(404, { error: 'No such seal.' });
}
