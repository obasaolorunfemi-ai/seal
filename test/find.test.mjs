// Titles are the sealer's own, and the public log can be searched.  npm run dev (MAIL_MOCK=1), then:  node test/find.test.mjs http://localhost:8787
import { sha256Hex } from '../lib/seal.js';

const BASE = process.argv[2] || 'http://localhost:8787';
let fails = 0;
const ok = (c, m) => { if (!c) { fails++; console.error('FAIL', m); } else console.log('ok  ', m); };
const H = (cookie) => ({ 'content-type': 'application/json', origin: BASE, ...(cookie ? { cookie } : {}) });
const post = (p, b, cookie) => fetch(BASE + p, { method: 'POST', headers: H(cookie), body: JSON.stringify(b) });
const get = async (p, cookie) => { const r = await fetch(BASE + p, { headers: cookie ? { cookie } : {} }); return { status: r.status, text: await r.text() }; };

const stamp = Date.now(), email = `find${stamp}@example.com`, secret = 'Private note ' + stamp;
await post('/v1/auth/request', { email });
const mail = JSON.parse((await get('/__dev/mail')).text).filter((m) => m.email === email).pop();
const cookie = ((await post('/v1/auth/verify', { email, code: mail.code })).headers.get('set-cookie') || '').split(';')[0];
const h = await sha256Hex('find' + stamp);
const made = await (await post('/v1/seal', { h, title: secret }, cookie)).json();
const id = made.seal.id, index = made.log.index;

// ---- titles ----
for (const path of [`/v1/lookup?p=user&id=${id}`, `/v1/by-hash?h=${h}`, `/v1/credential?id=${id}`, `/v1/credential?p=user&id=${id}`, `/v/${id}`, `/badge/${id}.svg`, `/log/leaves?start=${index}&limit=1`]) ok(!(await get(path)).text.includes(secret), 'no title for a stranger at ' + path.split('?')[0]);
ok((await get('/v1/mine', cookie)).text.includes(secret), 'the sealer still sees their title');
ok((await get('/v1/export', cookie)).text.includes(secret), 'and it is in their data export');

// ---- search ----
const find = async (q) => { const r = await get('/v1/log/search?q=' + encodeURIComponent(q)); return { status: r.status, text: r.text, lines: (JSON.parse(r.text).matches || []).map((m) => m.index) }; };
ok((await find(h)).lines.join() === String(index), 'found by the whole long number');
ok((await find(h.slice(0, 8).toUpperCase() + ' ' + h.slice(8, 16))).lines.includes(index), 'found by its first groups, with spaces and capitals');
ok((await find(String(index + 1))).lines.includes(index), 'found by line number');
ok((await find(id.toLowerCase())).lines.join() === String(index), 'found by seal number');
const one = await find(h);
ok(!one.text.includes(id) && !one.text.includes('@') && !one.text.includes(secret), 'a result holds no seal number, no address and no title');
ok((await find('zz!')).status === 400 && (await find('')).status === 400, 'something that cannot be searched for is refused');
ok((await find('ffffffffffffffffffffffffffff')).lines.length === 0, 'a number that is not there finds nothing');

if (fails) { console.error(fails + ' failed'); process.exit(1); }
console.log('\nall passed');
