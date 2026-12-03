// Abuse controls and the day's housekeeping.
// With the Worker running (npm run dev, with MAIL_MOCK=1 and ADMIN_KEY=dev-admin-key-dev-admin-key-1234 in .dev.vars):
//   node test/abuse.test.mjs http://localhost:8787
import { createHash } from 'node:crypto';
import { allowance, spike } from '../src/abuse.mjs';
import { verifyJws, parseJws } from '../lib/seal.js';

const BASE = process.argv[2] || 'http://localhost:8787';
let fails = 0;
const ok = (c, m) => { if (!c) { fails++; console.error('FAIL', m); } else console.log('ok  ', m); };
const H = (cookie) => ({ 'content-type': 'application/json', origin: BASE, ...(cookie ? { cookie } : {}) });
const post = (path, body, cookie, extra) => fetch(BASE + path, { method: 'POST', headers: { ...H(cookie), ...(extra || {}) }, body: JSON.stringify(body) });
const get = (path, cookie) => fetch(BASE + path, { headers: cookie ? { cookie } : {} });
const stamp = Date.now();
const hash = (s) => createHash('sha256').update(s + stamp + Math.random()).digest('hex');

// ---- new accounts get a smaller allowance (pure function) ----
{
  const now = Date.parse('2026-12-03T12:00:00Z');
  const env = { NEW_ACCOUNT_DAYS: '3', NEW_ACCOUNT_LIMIT: '5' };
  ok(allowance(env, '2026-12-02T12:00:00Z', now, 20) === 5, 'a one day old account gets the new account allowance');
  ok(allowance(env, '2026-11-29T12:00:00Z', now, 20) === 20, 'a four day old account gets the full allowance');
  ok(allowance(env, '2026-12-02T12:00:00Z', now, 3) === 3, 'the new account allowance never raises a lower limit');
  ok(allowance({}, '2026-12-03T11:00:00Z', now, 20) === 5, 'the defaults are 3 days and 5 seals');
  ok(allowance({ NEW_ACCOUNT_DAYS: '0' }, '2026-12-03T11:00:00Z', now, 20) === 20, 'zero days turns it off');
  ok(allowance(env, undefined, now, 20) === 20, 'an unknown creation date is not punished');
}

async function login(email) {
  await post('/v1/auth/request', { email });
  const code = (await (await get('/__dev/mail')).json()).filter((m) => m.email === email).pop().code;
  const r = await post('/v1/auth/verify', { email, code });
  return (r.headers.get('set-cookie') || '').split(';')[0];
}
const cookie = await login(`abuse${stamp}@example.com`);
const sealed = await (await post('/v1/seal', { h: hash('one'), title: 'for the report test' }, cookie)).json();
ok(!!sealed.seal, 'a seal to report');
const id = sealed.seal.id;

// ---- the record says how long the sealer has had an account ----
{
  const rec = await (await get(`/v1/lookup?p=user&id=${id}`)).json();
  ok(/^\d{4}-\d{2}$/.test(rec.sealerSince) && rec.sealerNew === true, 'the public record shows the month the sealer joined and that the account is new');
  ok(!('acct' in rec) && !JSON.stringify(rec).includes(`abuse${stamp}`), 'and nothing that identifies the account');
}

// ---- reports ----
{
  ok((await post('/v1/report', { id, reason: 'x' })).status === 400, 'a report needs a reason');
  ok((await post('/v1/report', { id: 'bad id!', reason: 'this is a long enough reason' })).status === 400, 'a report needs a valid seal id');
  ok((await fetch(BASE + '/v1/report', { method: 'POST', headers: { 'content-type': 'application/json', origin: 'https://evil.example' }, body: '{}' })).status === 403, 'a report from another site is refused');
  ok((await post('/v1/report', { id: 'S-DOESNOTEXIST0001', reason: 'this is a long enough reason' })).status === 404, 'a report about a seal that does not exist is refused');
  const r = await post('/v1/report', { id, reason: 'This looks like a forged invoice.', contact: 'someone@example.org' });
  ok(r.status === 200, 'a report is accepted');
}

// ---- the operator can withdraw a seal ----
{
  ok((await post('/v1/admin/revoke', { p: 'user', id })).status === 401, 'withdrawing a seal needs the operator key');
  ok((await post('/v1/admin/revoke', { p: 'user', id }, undefined, { authorization: 'Bearer wrong-wrong-wrong-wrong-wrong' })).status === 401, 'a wrong operator key is refused');
  ok((await post('/v1/admin/revoke', { p: 'user', id }, cookie)).status === 401, 'a normal sign in is not the operator');
  const key = 'dev-admin-key-dev-admin-key-1234';
  const r = await post('/v1/admin/revoke', { p: 'user', id, reason: 'Reported as a forgery' }, undefined, { authorization: 'Bearer ' + key });
  ok(r.status === 200, 'the operator can withdraw a seal');
  ok((await (await get(`/v1/lookup?p=user&id=${id}`)).json()).revoked === true, 'and the registry then says it is withdrawn');
  ok((await post('/v1/admin/revoke', { p: 'user', id: 'S-NOSUCHSEAL000001' }, undefined, { authorization: 'Bearer ' + key })).status === 404, 'withdrawing a seal that does not exist says so');
}

// ---- a spike raises one alert when it crosses the line, and never refuses anything (a stand in database) ----
{
  let count = 0; const alerts = [];
  const env = { DB: { prepare: (sql) => ({ bind: (...args) => ({ first: async () => ({ n: ++count }), run: async () => { if (/INSERT INTO alerts/.test(sql)) alerts.push(args); return {}; } }) }) } };
  for (let i = 0; i < 6; i++) await spike(env, 'product:inkstone', 3);
  ok(alerts.length === 1 && alerts[0][2] === 'spike' && alerts[0][3] === 'product:inkstone', 'crossing the hourly line raises exactly one alert');
  count = 0; alerts.length = 0;
  for (let i = 0; i < 3; i++) await spike(env, 'product:inkstone', 3);
  ok(alerts.length === 0, 'staying under the line raises none');
}
const status = await (await get('/v1/status')).json();
ok(typeof status.checks.attention.alertsLastHour === 'number', 'the status page counts recent alerts for the monitor');

// ---- the registry seals its own public keys document ----
{
  const doc = await (await get('/.well-known/seal-keys.json')).text();
  const h = createHash('sha256').update(doc).digest('hex');
  let rec;
  for (let i = 0; i < 20 && !rec; i++) { rec = (await (await get(`/v1/by-hash?h=${h}`)).json()).seals.find((s) => s.p === 'seal'); if (!rec) await new Promise((r) => setTimeout(r, 500)); }
  ok(!!rec && rec.id === 'KEYS-' + h.slice(0, 16), 'the keys document is sealed in the public log under its own hash');
  if (rec) {
    ok(rec.log && rec.log.index >= 0, 'with a place in the log');
    const keys = JSON.parse(doc).keys;
    const cred = await (await get(`/v1/log/proof?p=seal&id=${rec.id}`)).json();
    ok(cred && !cred.error, 'and the log can prove it');
  }
}

if (fails) { console.error(`${fails} failed`); process.exit(1); }
console.log('all passed');
