// With the Worker running (npm run dev):  node test/worker.test.mjs http://localhost:8787
import * as PDFLib from 'pdf-lib';
import { embed, scan, sha256Hex } from '../lib/seal.js';

const BASE = process.argv[2] || 'http://localhost:8787';
let fails = 0;
const ok = (c, m) => { if (!c) { fails++; console.error('FAIL', m); } else console.log('ok  ', m); };
const FS = { authorization: 'Bearer test-fieldstone-key-0123456789', 'content-type': 'application/json' };
const IS = { authorization: 'Bearer test-inkstone-key-0123456789', 'content-type': 'application/json' };
const post = (path, body, headers) => fetch(BASE + path, { method: 'POST', headers, body: JSON.stringify(body) });

const keys = (await (await fetch(BASE + '/.well-known/seal-keys.json')).json()).keys;
ok(keys.length >= 1 && !JSON.stringify(keys).includes('"d"'), 'public keys are published, no private part');

const payload = 'Report ID: T-' + Date.now() + '\nsome sealed text';
const h = await sha256Hex(payload);
const id = 'TEST-' + Date.now();
ok((await post('/v1/sign', { id, h }, { 'content-type': 'application/json' })).status === 401, 'signing needs a product key');
ok((await post('/v1/sign', { id, h }, { authorization: 'Bearer wrong', 'content-type': 'application/json' })).status === 401, 'a wrong key is refused');
ok((await post('/v1/sign', { id, h: 'nope' }, FS)).status === 400, 'a bad hash is refused');
const s1 = await (await post('/v1/sign', { id, h }, FS)).json();
ok(s1.seal && s1.seal.p === 'fieldstone' && s1.seal.kid === keys.filter((k) => (k.purpose || 'seal') === 'seal').pop().kid, 'a seal is issued for the product that asked');
const s2 = await (await post('/v1/sign', { id, h }, FS)).json();
ok(s2.seal.jws === s1.seal.jws, 'asking again returns the same seal');
ok((await post('/v1/sign', { id, h: await sha256Hex('different') }, FS)).status === 409, 'the same id with other content is refused');
const s3 = await (await post('/v1/sign', { id, h }, IS)).json();
ok(s3.seal.p === 'inkstone' && s3.seal.jws !== s1.seal.jws, 'another product has its own namespace and cannot reuse this seal');

const lk = await (await fetch(`${BASE}/v1/lookup?p=fieldstone&id=${id}`)).json();
ok(lk.registered && lk.h === h && !lk.revoked, 'lookup finds it');
ok((await (await fetch(`${BASE}/v1/lookup?p=fieldstone&id=nothere-1`)).json()).registered === false, 'lookup says unknown ids are unregistered');

const lookup = async (p, i) => (await fetch(`${BASE}/v1/lookup?p=${p}&id=${encodeURIComponent(i)}`)).json();
const d = await PDFLib.PDFDocument.create(); d.addPage();
const pdf = await embed(await d.save(), { seal: s1.seal, payload }, PDFLib);
let r = await scan(pdf, { PDFLib, keys, lookup });
ok(r.status === 'genuine' && r.checks.registry === 'registered', 'a PDF sealed by the Worker scans as genuine against the live registry');

ok((await post('/v1/revoke', { id }, IS)).status === 200 && !(await lookup('fieldstone', id)).revoked, 'a product can only revoke its own seal, not another product\'s');
ok((await post('/v1/revoke', { id }, FS)).status === 200, 'its owner can revoke it');
r = await scan(pdf, { PDFLib, keys, lookup });
ok(r.status === 'revoked', 'a revoked seal scans as withdrawn');

let limited = 0;
for (let i = 0; i < 25; i++) if ((await post('/v1/sign', { id: 'LIM-' + Date.now() + '-' + i, h }, IS)).status === 429) limited++;
ok(limited > 0, 'the daily limit stops a runaway product');

const page = await fetch(BASE + '/');
ok(page.status === 200 && (await page.text()).includes('Prove a file is exactly'), 'the scan page is served');
ok((await fetch(BASE + '/seal.js')).status === 200, 'the library is served');


// ---- network fingerprint ----
ok((await post('/v1/network', { ip: '203.0.113.7' }, { 'content-type': 'application/json' })).status === 401, 'a network hash needs a product key');
ok((await post('/v1/network', { ip: 'not an address' }, FS)).status === 400, 'a bad address is refused');
const n1 = await (await post('/v1/network', { ip: '203.0.113.7', c: 'NG' }, FS)).json();
const n2 = await (await post('/v1/network', { ip: '203.0.113.200' }, FS)).json();
const n3 = await (await post('/v1/network', { ip: '203.0.114.7' }, FS)).json();
ok(/^[0-9a-f]{32}$/.test(n1.n) && n1.c === 'NG', 'a network gives a 32 character hash and passes the country back');
ok(n1.n === n2.n, 'two addresses on one /24 give the same hash');
ok(n1.n !== n3.n, 'another network gives another hash');
const n4 = await (await post('/v1/network', { ip: '2001:db8:1:2::9' }, FS)).json();
const n5 = await (await post('/v1/network', { ip: '2001:0db8:0001:ffff::1' }, FS)).json();
ok(n4.n === n5.n, 'two IPv6 addresses on one /48 give the same hash');
const n6 = await (await post('/v1/network', { ip: '203.0.113.7' }, IS)).json();
ok(n6.n !== n1.n, 'the same network hashes differently for another product');
ok(!JSON.stringify(n1).includes('203.0.113'), 'the answer carries no address');

if (fails) { console.error(fails + ' failed'); process.exit(1); }
console.log('\nall passed');
