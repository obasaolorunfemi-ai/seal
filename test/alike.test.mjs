// A sealed picture can be found again after it has been resized.  npm run dev (MAIL_MOCK=1), then:  node test/alike.test.mjs http://localhost:8787
import { sha256Hex } from '../lib/seal.js';
import { codeOf, SIDE } from '../public/look.js';

const BASE = process.argv[2] || 'http://localhost:8787';
let fails = 0;
const ok = (c, m) => { if (!c) { fails++; console.error('FAIL', m); } else console.log('ok  ', m); };
const H = (cookie) => ({ 'content-type': 'application/json', origin: BASE, ...(cookie ? { cookie } : {}) });
const post = (p, b, cookie) => fetch(BASE + p, { method: 'POST', headers: H(cookie), body: JSON.stringify(b) });
const takeDown = (id) => fetch(BASE + '/v1/admin/revoke', { method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer ' + (process.env.ADMIN_KEY || 'dev-admin-key-dev-admin-key-1234') }, body: JSON.stringify({ p: 'user', id }) });
const apart = (a, b) => [...a].reduce((n, c, i) => { let x = parseInt(c, 16) ^ parseInt(b[i], 16); while (x) { n += x & 1; x >>= 1; } return n; }, 0);

// the code itself
const stamp = Date.now();
// a made up picture with detail at every scale the code looks at, as a photograph has
const picture = (seed) => {
  let s = seed; const rnd = () => (s = (s * 48271) % 2147483647) / 2147483647;
  const waves = Array.from({ length: 256 }, () => (rnd() - 0.5) * 24);
  return Float64Array.from({ length: SIDE * SIDE }, (_, i) => { const x = (2 * (i % SIDE) + 1) / (2 * SIDE), y = (2 * Math.floor(i / SIDE) + 1) / (2 * SIDE); let v = 128; for (let k = 1; k < 256; k++) v += waves[k] * Math.cos(Math.PI * (k % 16) * x) * Math.cos(Math.PI * Math.floor(k / 16) * y); return v; });
};
const one = picture((stamp % 100000) + 1), two = picture((stamp % 100000) + 77);
const code = codeOf(one);
ok(/^[a-f0-9]{64}$/.test(code), 'a picture gets a 64 character code');
ok(apart(code, codeOf(one.map((v, i) => Math.min(255, v + (i % 7) - 3)))) <= 15, 'a little noise, as compression adds, keeps the code close');
ok(apart(code, codeOf(two)) > 60, 'a different picture is far away');
ok(codeOf(new Float64Array(SIDE * SIDE).fill(250)) === null, 'a blank page gets no code');

// through the service
const email = `look${stamp}@example.com`;
await post('/v1/auth/request', { email });
const mail = (await (await fetch(BASE + '/__dev/mail')).json()).filter((m) => m.email === email).pop();
const cookie = ((await post('/v1/auth/verify', { email, code: mail.code })).headers.get('set-cookie') || '').split(';')[0];
const flip = (hex, n) => [...hex].map((c, i) => (i < n ? (parseInt(c, 16) ^ 1).toString(16) : c)).join('');
const sealed = await (await post('/v1/seal', { h: await sha256Hex('pic' + stamp), title: 'a photo', look: { h: code, r: 1.5 } }, cookie)).json();
const like = async (h, r) => (await (await post('/v1/like', { h, r })).json()).seals.map((s) => s.id);
ok((await like(code, 1.5)).includes(sealed.seal.id), 'the same code finds the seal');
ok((await like(flip(code, 15), 1.501)).includes(sealed.seal.id), '15 marks apart is still found');
ok(!(await like(flip(code, 16), 1.5)).includes(sealed.seal.id), '16 marks apart is not');
ok(!(await like(code, 1)).includes(sealed.seal.id), 'a different shape (a crop) is not');
ok((await post('/v1/like', { h: 'x', r: 1 })).status === 400, 'a bad code is refused');
const late = await (await post('/v1/seal', { h: await sha256Hex('later' + stamp) }, cookie)).json();
ok(!(await like(flip(code, 40), 1.5)).includes(late.seal.id), 'a seal made without a code is not found');
await post('/v1/seal', { h: await sha256Hex('later' + stamp), look: { h: flip(code, 40), r: 1.5 } }, cookie);
ok((await like(flip(code, 40), 1.5)).includes(late.seal.id), 'sealing the same file again with the box ticked adds its code');
await takeDown(sealed.seal.id);
ok((await (await post('/v1/like', { h: code, r: 1.5 })).json()).seals.find((s) => s.id === sealed.seal.id)?.revoked === true, 'a withdrawn seal is shown as withdrawn');
ok((await post('/v1/account/delete', { confirm: true }, cookie)).status === 200 && !(await like(code, 1.5)).includes(sealed.seal.id), 'closing the account deletes its picture codes');

if (fails) { console.error(fails + ' failed'); process.exit(1); }
console.log('\nall passed');
