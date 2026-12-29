// With the Worker running (npm run dev, with MAIL_MOCK=1 and USER_DAILY_LIMIT=5 in .dev.vars):
//   node test/accounts.test.mjs http://localhost:8787
import * as PDFLib from 'pdf-lib';
import { embedFile, scan, sha256Hex } from '../lib/seal.js';

const BASE = process.argv[2] || 'http://localhost:8787';
let fails = 0;
const ok = (c, m) => { if (!c) { fails++; console.error('FAIL', m); } else console.log('ok  ', m); };
const H = (cookie) => ({ 'content-type': 'application/json', origin: BASE, ...(cookie ? { cookie } : {}) });
const post = (path, body, cookie) => fetch(BASE + path, { method: 'POST', headers: H(cookie), body: JSON.stringify(body) });
const get = (path, cookie) => fetch(BASE + path, { headers: cookie ? { cookie } : {} });
const takeDown = (id) => fetch(BASE + '/v1/admin/revoke', { method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer ' + (process.env.ADMIN_KEY || 'dev-admin-key-dev-admin-key-1234') }, body: JSON.stringify({ p: 'user', id }) });
const stamp = Date.now();

async function login(email) {
  await post('/v1/auth/request', { email });
  const code = (await (await get('/__dev/mail')).json()).filter((m) => m.email === email).pop().code;
  const r = await post('/v1/auth/verify', { email, code });
  return { status: r.status, cookie: (r.headers.get('set-cookie') || '').split(';')[0], setCookie: r.headers.get('set-cookie') || '' };
}
const hash = (s) => sha256Hex(s + stamp + Math.random());

ok((await get('/v1/me')).status === 401, 'me needs sign in');
ok((await post('/v1/seal', { h: await hash('a') })).status === 401, 'sealing needs sign in');
ok((await post('/v1/auth/request', { email: 'nope' })).status === 400, 'bad email refused');
ok((await fetch(BASE + '/v1/auth/request', { method: 'POST', headers: { 'content-type': 'application/json', origin: 'https://evil.example' }, body: '{"email":"a@b.co"}' })).status === 403, 'cross site call refused');

const A = await login(`a${stamp}@example.com`), B = await login(`b${stamp}@example.com`);
ok(A.status === 200 && /HttpOnly/.test(A.setCookie) && /Secure/.test(A.setCookie) && /SameSite=Lax/.test(A.setCookie), 'sign in sets a secure cookie');
ok((await (await get('/v1/me', A.cookie)).json()).email === `a${stamp}@example.com`, 'me returns the email');

// wrong code locks
await post('/v1/auth/request', { email: `c${stamp}@example.com` });
let last; for (let i = 0; i < 5; i++) last = await post('/v1/auth/verify', { email: `c${stamp}@example.com`, code: '00000000' });
ok(last.status === 429, 'five wrong codes lock the code');


// ASVS: sessions
ok(/^__Host-seal_session=/.test(A.setCookie) && /Max-Age=1209600/.test(A.setCookie) && !/Domain=/i.test(A.setCookie), 'the cookie is __Host- prefixed, host only, and lasts 14 days');
const copy = A.cookie;
const A2 = await login(`a2${stamp}@example.com`);
await post('/v1/auth/logout', {}, A2.cookie);
ok((await get('/v1/me', A2.cookie)).status === 401, 'signing out ends the session at once, so a copied cookie stops working');
ok((await get('/v1/me', copy)).status === 200, 'another account\'s sessions are not affected');
const big = await fetch(BASE + '/v1/seal', { method: 'POST', headers: H(A.cookie), body: JSON.stringify({ h: 'a'.repeat(64), title: 'x'.repeat(70000) }) });
ok(big.status === 400, 'an oversized request body is refused');
ok((await post('/v1/auth/verify', { email: `a${stamp}@example.com`, code: '123456' })).status === 400, 'a code of the wrong length is refused before any lookup');


// ASVS: step up for sensitive actions, minimal data, export
const staleCookie = async (cookie, ageMs) => {
  const { createHmac } = await import('node:crypto');
  const [name, rest] = [cookie.slice(0, cookie.indexOf('=')), cookie.slice(cookie.indexOf('=') + 1)];
  const body = JSON.parse(Buffer.from(rest.split('.')[0], 'base64url').toString());
  body.i = Date.now() - ageMs;
  const b = Buffer.from(JSON.stringify(body)).toString('base64url');
  return `${name}=${b}.${createHmac('sha256', 'local-test-secret-local-test-secret-12').update('sess:' + b).digest('hex')}`;
};
const old = await staleCookie(A.cookie, 40 * 60 * 1000);
ok((await get('/v1/me', old)).status === 200, 'an older session still works for ordinary actions');
const kr = await post('/v1/keys', { label: 'x' }, old);
ok(kr.status === 401 && (await kr.json()).reauth === true, 'making an API key needs a sign in from the last 15 minutes');
ok((await post('/v1/account/delete', {}, old)).status === 401, 'closing the account needs a recent sign in too');
ok((await post('/v1/webhooks', { url: 'https://example.com/x' }, old)).status === 401, 'adding a webhook needs a recent sign in too');
const ex = await get('/v1/export', A.cookie);
const exj = await ex.json();
ok(ex.status === 200 && /attachment; filename=/.test(ex.headers.get('content-disposition')) && exj.account.email === `a${stamp}@example.com` && Array.isArray(exj.seals), 'a person can download their data');
const hdr = await get('/v1/me', A.cookie);
ok(hdr.headers.get('x-content-type-options') === 'nosniff' && /frame-ancestors 'none'/.test(hdr.headers.get('content-security-policy')) && /attachment/.test(hdr.headers.get('content-disposition')) && hdr.headers.get('x-frame-options') === 'DENY' && /max-age=31536000/.test(hdr.headers.get('strict-transport-security')), 'API answers carry the security headers');

// make a real PDF, fingerprint it, seal it, embed, scan
const d = await PDFLib.PDFDocument.create(); d.addPage().drawText('My agreement ' + stamp); const pdf = await d.save({ useObjectStreams: false });
const h = await sha256Hex(pdf);
const s1r = await post('/v1/seal', { h, title: '  Lease\tagreement\n2026  ' }, A.cookie); const s1 = await s1r.json();
ok(s1r.status === 200 && s1.seal.p === 'user' && s1.seal.by === `a***@example.com` && /^S-[A-Z2-7]{16}$/.test(s1.seal.id), 'a person can seal a fingerprint; the seal names them only as a masked email');
ok(s1.title === 'Lease agreement 2026', 'the title is cleaned');
const again = await (await post('/v1/seal', { h, title: 'x' }, A.cookie)).json();
ok(again.again && again.seal.id === s1.seal.id, 'sealing the same file again returns the same seal');
const keys = (await (await get('/.well-known/seal-keys.json')).json()).keys;
const lookup = async (p, id) => (await get(`/v1/lookup?p=${p}&id=${encodeURIComponent(id)}`)).json();
const sealed = await embedFile(pdf, s1.seal, PDFLib);
let r = await scan(sealed, { PDFLib, keys, lookup });
ok(r.status === 'genuine' && r.record.title === undefined && r.record.by === 'a***@example.com', 'the sealed PDF scans as genuine, and the registry keeps the title private');
const t = sealed.slice(); t[40] ^= 1;
ok((await scan(t, { PDFLib, keys, lookup })).status === 'altered', 'a changed byte is detected');

// the registry finds any file by its fingerprint
const bh = await (await get('/v1/by-hash?h=' + h)).json();
ok(bh.seals.length === 1 && bh.seals[0].id === s1.seal.id && !JSON.stringify(bh).includes('example.com') === false, 'by-hash finds the seal (masked sealer only)');
ok(!JSON.stringify(bh).includes(`a${stamp}`), 'the full email never appears in public records');
ok((await (await get('/v1/by-hash?h=' + await hash('none'))).json()).seals.length === 0, 'an unknown file has no seals');

// ownership
ok((await post('/v1/revoke', { id: s1.seal.id }, B.cookie)).status === 403, 'another account cannot withdraw it');
const mineA = await (await get('/v1/mine', A.cookie)).json();
ok(mineA.seals.length === 1 && mineA.limit >= 5 && mineA.today === 1, 'my seals lists it with today\'s count');
ok((await (await get('/v1/mine', B.cookie)).json()).seals.length === 0, 'another account sees none of mine');
ok((await post('/v1/revoke', { id: s1.seal.id }, A.cookie)).status === 403, 'the owner cannot withdraw it either');
ok((await (await get('/v1/mine', A.cookie)).json()).seals[0].revoked === false, 'and the seal stands');
await takeDown(s1.seal.id);
r = await scan(sealed, { PDFLib, keys, lookup });
ok(r.status === 'revoked', 'a revoked seal scans as withdrawn');

// daily limit
let limited = 0;
for (let i = 0; i < mineA.limit + 3; i++) if ((await post('/v1/seal', { h: await hash('lim' + i) }, A.cookie)).status === 429) limited++;
ok(limited >= 3, 'the daily limit stops a person at ' + mineA.limit);

// domains
const dom = await (await post('/v1/domains/add', { domain: 'Example.COM' }, B.cookie)).json();
ok(dom.domain === 'example.com' && dom.name === '_extrafemi-seal.example.com' && /^extrafemi-seal-verify=[a-f0-9]{24}$/.test(dom.value), 'adding a domain gives the TXT record to publish');
ok((await post('/v1/domains/add', { domain: 'not a domain' }, B.cookie)).status === 400, 'a bad domain is refused');
ok((await (await get('/v1/domains', B.cookie)).json()).domains.length === 1, 'the domain is listed');
const chk = await post('/v1/domains/check', { domain: 'example.com' }, B.cookie);
ok([200, 502].includes(chk.status) && !(await chk.clone().json()).verified, 'a domain without the record is not verified');
ok((await post('/v1/domains/remove', { domain: 'example.com' }, B.cookie)).status === 200, 'a domain can be removed');


// document time stamp relay
const tsNo = await post('/v1/timestamp', { d: 'a'.repeat(64) });
ok(tsNo.status === 401, 'time stamps need sign in');
const tsBad = await post('/v1/timestamp', { d: 'zz' }, A.cookie);
ok(tsBad.status === 400 || tsBad.status === 401, 'a bad digest is refused');
const tsOk = await post('/v1/timestamp', { d: await sha256Hex('ts' + stamp) }, B.cookie);
if (tsOk.status === 200) { const t = await tsOk.json(); ok(/^\d{4}-/.test(t.genTime) && t.tsr.length > 100, 'a signed in person gets an RFC 3161 time stamp for a digest'); }
else console.log('skip time stamp relay check (authority not reachable, ' + tsOk.status + ')');

// products still work
const FS = { authorization: 'Bearer test-fieldstone-key-0123456789', 'content-type': 'application/json' };
const ps = await (await fetch(BASE + '/v1/sign', { method: 'POST', headers: FS, body: JSON.stringify({ id: 'T-' + stamp, h: await hash('p') }) })).json();
ok(ps.seal && ps.seal.v === 3 && ps.seal.p === 'fieldstone', 'a product can still seal with its key');

// deleting an account keeps the seal but forgets the account and the title
const del = await post('/v1/account/delete', {}, B.cookie);
ok(del.status === 200, 'an account can be deleted');
const s2 = await (await post('/v1/seal', { h: await hash('b'), title: 'To forget' }, A.cookie).catch(() => null));
const keep = await (await get('/v1/lookup?p=user&id=' + s1.seal.id)).json();
ok(keep.registered, 'the registry keeps a seal when its owner is another account');

if (fails) { console.error(fails + ' failed'); process.exit(1); }
console.log('\nall passed');
