// API keys, batch seals with receipts, webhooks.  npm run dev (MAIL_MOCK=1, WEBHOOK_ALLOW_LOCAL=1, BATCH_MAX=256), then:
//   node test/api.test.mjs http://localhost:8787
import http from 'node:http';
import { createHmac } from 'node:crypto';
import { sha256Hex } from '../lib/seal.js';
import { verifyBatchReceipt } from '../lib/batch.js';

const BASE = process.argv[2] || 'http://localhost:8787';
let fails = 0;
const ok = (c, m) => { if (!c) { fails++; console.error('FAIL', m); } else console.log('ok  ', m); };
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const H = (cookie) => ({ 'content-type': 'application/json', origin: BASE, ...(cookie ? { cookie } : {}) });
const post = (p, b, cookie, extra) => fetch(BASE + p, { method: 'POST', headers: { ...H(cookie), ...(extra || {}) }, body: JSON.stringify(b) });
const get = (p, cookie, extra) => fetch(BASE + p, { headers: { ...(cookie ? { cookie } : {}), ...(extra || {}) } });
const takeDown = (id) => fetch(BASE + '/v1/admin/revoke', { method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer ' + (process.env.ADMIN_KEY || 'dev-admin-key-dev-admin-key-1234') }, body: JSON.stringify({ p: 'user', id }) });
const stamp = Date.now();

const email = `api${stamp}@example.com`;
await post('/v1/auth/request', { email });
const code = (await (await get('/__dev/mail')).json()).filter((m) => m.email === email).pop().code;
const cookie = ((await post('/v1/auth/verify', { email, code })).headers.get('set-cookie') || '').split(';')[0];
const keys = (await (await get('/.well-known/seal-keys.json')).json()).keys;

// ---- API keys ----
ok((await post('/v1/keys', { label: 'x' })).status === 401, 'creating a key needs a signed in browser');
const k1 = await (await post('/v1/keys', { label: '  CI  server ' }, cookie)).json();
ok(/^sk_[a-z2-7]{40}$/.test(k1.key) && k1.id.length === 8, 'a key is made and shown once');
const list = await (await get('/v1/keys', cookie)).json();
ok(list.keys.length === 1 && list.keys[0].label === 'CI server' && !JSON.stringify(list).includes(k1.key), 'the list never shows the key again');
const KEY = { authorization: 'Bearer ' + k1.key };
const noOrigin = await fetch(BASE + '/v1/seal', { method: 'POST', headers: { 'content-type': 'application/json', ...KEY }, body: JSON.stringify({ h: await sha256Hex('k' + stamp), title: 'by key' }) });
const sk = await noOrigin.json();
ok(noOrigin.status === 200 && sk.seal.by === `a***@example.com`, 'a key seals as its account, with no cookie and no origin header');
ok((await fetch(BASE + '/v1/seal', { method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer sk_' + 'a'.repeat(40) }, body: '{}' })).status === 401, 'a wrong key is refused');
ok((await get('/v1/keys', null, KEY)).status === 401, 'a key cannot manage keys');
ok((await fetch(BASE + '/v1/mine', { headers: KEY })).status === 401, 'a key cannot read the account page');

// ---- batch ----
const N = 37;
const items = []; for (let i = 0; i < N; i++) items.push({ h: await sha256Hex(`reading ${stamp} ${i}`), ref: 'sensor-7/' + i });
const t0 = Date.now();
const b = await post('/v1/batch', { items, title: 'Cold room 7, 3 Dec' }, null, KEY);
const bj = await b.json();
ok(b.status === 200 && bj.seal.k === 'batch' && bj.seal.n === N && bj.count === N && bj.seal.h === bj.root && /^B-/.test(bj.seal.id), `one seal over ${N} items (${Date.now() - t0} ms)`);
ok(bj.receipts.length === N && bj.receipts[5].ref === 'sensor-7/5' && bj.receipts[5].h === items[5].h, 'each item gets a receipt with its own reference');
let allOk = true;
for (const r of bj.receipts) if (!(await verifyBatchReceipt(r, keys)).ok) allOk = false;
ok(allOk, 'every receipt verifies offline against the published key');
ok(!(await verifyBatchReceipt({ ...bj.receipts[3], h: await sha256Hex('another') }, keys)).ok, 'a receipt for an item that was not in the batch fails');
ok(!(await verifyBatchReceipt({ ...bj.receipts[3], index: 4 }, keys)).ok, 'a receipt with the wrong position fails');
const rec = await (await get(`/v1/lookup?p=user&id=${bj.seal.id}`)).json();
ok(rec.registered && rec.k === 'batch' && rec.n === N && rec.log && rec.log.index >= 0, 'the registry and the log hold the batch as one entry');
ok((await post('/v1/batch', { items: [{ h: 'zz' }] }, null, KEY)).status === 400, 'a bad fingerprint is refused');
ok((await post('/v1/batch', { items: [] }, null, KEY)).status === 400, 'an empty batch is refused');
const many = []; for (let i = 0; i < 300; i++) many.push({ h: 'a'.repeat(64) });
ok((await post('/v1/batch', { items: many }, null, KEY)).status === 413, 'a batch over the size limit is refused');
const one = await (await post('/v1/batch', { items: [{ h: await sha256Hex('solo' + stamp) }] }, null, KEY)).json();
ok(one.count === 1 && (await verifyBatchReceipt(one.receipts[0], keys)).ok, 'a batch of one works');

// ---- webhooks ----
const got = [];
const srv = http.createServer((req, res) => { let d = ''; req.on('data', (c) => (d += c)); req.on('end', () => { got.push({ headers: req.headers, body: d }); res.writeHead(200); res.end('ok'); }); });
await new Promise((r) => srv.listen(0, '127.0.0.1', r));
const port = srv.address().port;
ok((await post('/v1/webhooks', { url: 'http://example.com/x' }, cookie)).status === 400, 'a webhook must be https');
ok((await post('/v1/webhooks', { url: 'https://127.0.0.1/x' }, cookie)).status === 400, 'a webhook cannot point at an IP address');
ok((await post('/v1/webhooks', { url: 'https://app.local/x' }, cookie)).status === 400, 'a webhook cannot point at a .local or internal name');
ok((await post('/v1/webhooks', { url: 'https://example.com:8443/x' }, cookie)).status === 400, 'a webhook cannot use another port');
const wh = await (await post('/v1/webhooks', { url: `http://localhost:${port}/hook`, events: ['seal.created', 'batch.created', 'seal.revoked'] }, cookie)).json();
ok(wh.id && /^whsec_[a-f0-9]{40}$/.test(wh.secret), 'a webhook is made and its signing secret shown once');
await post('/v1/webhooks/test', { id: wh.id }, cookie);
ok(got.length === 1 && JSON.parse(got[0].body).type === 'ping', 'a test ping arrives');
const sig = got[0].headers['seal-signature'];
const [tpart, vpart] = sig.split(',');
const expect = createHmac('sha256', wh.secret).update(`${tpart.slice(2)}.${got[0].body}`).digest('hex');
ok(vpart === 'v1=' + expect, 'the Seal-Signature header is HMAC SHA 256 over "timestamp.body" with the secret');
const sealed = await (await post('/v1/seal', { h: await sha256Hex('hooked' + stamp), title: 'hooked' }, null, KEY)).json();
for (let i = 0; i < 20 && got.length < 2; i++) await wait(250);
const ev = got[1] && JSON.parse(got[1].body);
ok(ev && ev.type === 'seal.created' && ev.data.seal.id === sealed.seal.id && !JSON.stringify(ev).includes(email), 'creating a seal sends seal.created (no email in it)');
await takeDown(sealed.seal.id);
for (let i = 0; i < 20 && got.length < 3; i++) await wait(250);
ok(got[2] && JSON.parse(got[2].body).type === 'seal.revoked', 'a seal withdrawn by the operator sends seal.revoked');
await wait(600);
const wl = await (await get('/v1/webhooks', cookie)).json();

ok(wl.webhooks.length === 1 && wl.webhooks[0].recent.length >= 3 && wl.webhooks[0].recent[0].status === 200 && !JSON.stringify(wl).includes(wh.secret), 'recent deliveries are listed, the secret is not');
await post('/v1/webhooks/remove', { id: wh.id }, cookie);
const before = got.length; await post('/v1/seal', { h: await sha256Hex('after' + stamp) }, null, KEY); await wait(1500);
ok(got.length === before, 'a removed webhook receives nothing');
srv.close();


// ---- reserved ids and badges ----
const rsv = await (await post('/v1/seal/reserve', {}, cookie)).json();
ok(/^S-[A-Z2-7]{16}$/.test(rsv.id), 'an id can be reserved before sealing');
const email2 = `api2${stamp}@example.com`;
await post('/v1/auth/request', { email: email2 });
const code2 = (await (await get('/__dev/mail')).json()).filter((m) => m.email === email2).pop().code;
const cookie2 = ((await post('/v1/auth/verify', { email: email2, code: code2 })).headers.get('set-cookie') || '').split(';')[0];
ok((await post('/v1/seal', { h: await sha256Hex('r1' + stamp), id: rsv.id }, cookie2)).status === 400, 'someone else cannot use your reserved id');
ok((await post('/v1/seal', { h: await sha256Hex('r2' + stamp), id: 'S-AAAAAAAAAAAAAAAA' }, cookie)).status === 400, 'an id that was never reserved is refused');
const rs = await (await post('/v1/seal', { h: await sha256Hex('r3' + stamp), id: rsv.id, title: 'with a QR' }, cookie)).json();
ok(rs.seal && rs.seal.id === rsv.id, 'the seal is made under the reserved id');
ok((await post('/v1/seal', { h: await sha256Hex('r4' + stamp), id: rsv.id }, cookie)).status === 400, 'a reserved id works only once');
const bd = await get(`/badge/${rsv.id}.svg`);
const bt = await bd.text();
ok(bd.status === 200 && bd.headers.get('content-type') === 'image/svg+xml' && bt.startsWith('<svg') && /Sealed \d{4}-\d\d-\d\d/.test(bt) && bt.includes('#14633a'), 'the badge says Sealed with the date, in green');
ok((await post('/v1/revoke', { id: rsv.id }, cookie)).status === 403, 'the person who made a seal cannot withdraw it');
await takeDown(rsv.id);
ok((await (await get(`/badge/${rsv.id}.svg`)).text()).includes('Withdrawn'), 'the badge says Withdrawn after withdrawal');
ok((await (await get('/badge/S-NOSUCHSEAL000001.svg')).text()).includes('Not found'), 'an unknown seal gets a Not found badge');
ok(!(await (await get('/badge/S-A%3Cscript%3E.svg')).text()).includes('<script>'), 'nothing from the URL is put in the badge');   // the site's own not found page loads scripts by src

// ---- revoking a key ----
ok((await post('/v1/keys/revoke', { id: k1.id }, cookie)).status === 200, 'a key can be revoked');
ok((await fetch(BASE + '/v1/seal', { method: 'POST', headers: { 'content-type': 'application/json', ...KEY }, body: JSON.stringify({ h: await sha256Hex('late' + stamp) }) })).status === 401, 'a revoked key stops working at once');

if (fails) { console.error(fails + ' failed'); process.exit(1); }
console.log('\nall passed');
