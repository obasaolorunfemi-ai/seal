// What does a seal cost against Cloudflare's free plan?  Run the Worker with DEBUG_METRICS=1 (in .dev.vars) and MAIL_MOCK=1:
//   npm run dev     then     node scripts/capacity.mjs http://localhost:8787
// Free plan limits (as published by Cloudflare, check them for today's numbers): D1 100,000 rows written and 5,000,000 rows
// read per day; Workers 100,000 requests per day and 10 ms CPU per request. D1 counts every index entry as a row written.
const BASE = process.argv[2] || 'http://localhost:8787';
const H = (c) => ({ 'content-type': 'application/json', origin: BASE, ...(c ? { cookie: c } : {}) });
const call = async (path, body, cookie) => {
  const t = performance.now();
  const r = await fetch(BASE + path, { method: body ? 'POST' : 'GET', headers: H(cookie), body: body ? JSON.stringify(body) : undefined });
  return { r, ms: performance.now() - t, w: Number(r.headers.get('x-d1-rows-written') || 0), rd: Number(r.headers.get('x-d1-rows-read') || 0), q: Number(r.headers.get('x-d1-queries') || 0), um: Number(r.headers.get('x-d1-unmetered') || 0), app: r.headers.get('server-timing') };
};
const sha = async (s) => [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)))].map((b) => b.toString(16).padStart(2, '0')).join('');
const email = `cap${Date.now()}@example.com`;
await call('/v1/auth/request', { email });
const code = (await (await fetch(BASE + '/__dev/mail')).json()).filter((m) => m.email === email).pop().code;
const login = await call('/v1/auth/verify', { email, code });
const cookie = (login.r.headers.get('set-cookie') || '').split(';')[0];

const rows = [];
const add = (name, x) => rows.push({ name, written: x.w, read: x.rd, queries: x.q, unmetered: x.um, ms: +x.ms.toFixed(1) });
add('sign in (verify code)', login);
const key = await (await call('/v1/keys', { label: 'cap' }, cookie)).r.json();
const warm = await call('/v1/seal', { h: await sha('warm' + Date.now()) }, cookie);   // first request pays for table creation
const seals = [];
for (let i = 0; i < 5; i++) seals.push(await call('/v1/seal', { h: await sha('cap' + Date.now() + i) }, cookie));
const mid = seals[2]; add('seal one file (typical)', mid);
const lk = await call(`/v1/lookup?p=user&id=none-${Date.now()}`); add('check one seal (lookup)', lk);
const bh = await call('/v1/by-hash?h=' + await sha('nothing')); add('check by fingerprint', bh);
const items = []; for (let i = 0; i < 200; i++) items.push({ h: await sha('item' + Date.now() + i) });
const b = await call('/v1/batch', { items }, cookie); add('batch seal, 200 items', b);
add('log checkpoint', await call('/log/checkpoint'));
console.log('operation'.padEnd(28), 'rows written'.padStart(13), 'rows read'.padStart(10), 'queries'.padStart(8), 'ms'.padStart(8));
for (const r of rows) console.log(r.name.padEnd(28), String(r.written).padStart(13), String(r.read).padStart(10), String(r.queries + (r.unmetered ? '*' : '')).padStart(8), String(r.ms).padStart(8));
console.log('\n* the usage counter is an upsert that returns a row (RETURNING), which this tool cannot meter; it is added below as 2 rows.');
const perSeal = mid.w + 2;   // plus the daily usage counter, an upsert that returns a row and so is not metered above
console.log(`\nA typical seal writes about ${perSeal} rows (including index entries).`);
console.log(`At 100,000 rows written a day, the free plan allows about ${Math.floor(100000 / perSeal).toLocaleString()} seals a day. One batch seal writes about ${b.w + 2} rows however many items it holds.`);
console.log(`Checks (lookups) write nothing and read a few rows: the 5,000,000 daily read limit and the 100,000 daily request limit come first, so checking is limited at about 100,000 a day.`);
console.log(`Local wall clock per request is above; CPU time on Cloudflare is the 10 ms free plan limit. Signing and hashing use the platform's native crypto.`);
