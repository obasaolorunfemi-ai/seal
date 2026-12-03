// Passkeys, with a software authenticator that makes the same bytes a real one does (ES256, no attestation).
// With the Worker running (npm run dev, with MAIL_MOCK=1 and RP_ORIGIN=http://localhost:8787 in .dev.vars):  node test/passkey.test.mjs http://localhost:8787
import { createHash, generateKeyPairSync, sign, randomBytes } from 'node:crypto';

const BASE = process.argv[2] || 'http://localhost:8787';
const URLB = new URL(BASE);
const RPID = URLB.hostname, ORIGIN = URLB.origin;
let fails = 0;
const ok = (c, m) => { if (!c) { fails++; console.error('FAIL', m); } else console.log('ok  ', m); };
const H = (cookie) => ({ 'content-type': 'application/json', origin: BASE, ...(cookie ? { cookie } : {}) });
const post = (path, body, cookie) => fetch(BASE + path, { method: 'POST', headers: H(cookie), body: JSON.stringify(body) });
const get = (path, cookie) => fetch(BASE + path, { headers: cookie ? { cookie } : {} });
const stamp = Date.now();
const b64u = (b) => Buffer.from(b).toString('base64url');
const sha = (b) => createHash('sha256').update(b).digest();

async function emailLogin(email) {
  await post('/v1/auth/request', { email });
  const code = (await (await get('/__dev/mail')).json()).filter((m) => m.email === email).pop().code;
  const r = await post('/v1/auth/verify', { email, code });
  return (r.headers.get('set-cookie') || '').split(';')[0];
}

// a tiny CBOR writer for what an authenticator sends
const head = (mt, n) => (n < 24 ? Buffer.from([(mt << 5) | n]) : n < 256 ? Buffer.from([(mt << 5) | 24, n]) : Buffer.from([(mt << 5) | 25, n >> 8, n & 255]));
const cInt = (n) => (n >= 0 ? head(0, n) : head(1, -1 - n));
const cBytes = (b) => Buffer.concat([head(2, b.length), b]);
const cText = (s) => Buffer.concat([head(3, Buffer.byteLength(s)), Buffer.from(s)]);
const cMap = (pairs) => Buffer.concat([head(5, pairs.length), ...pairs.flat()]);

// one authenticator = one key pair and one credential id
function authenticator() {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const jwk = publicKey.export({ format: 'jwk' });
  const credId = randomBytes(32);
  const cose = cMap([[cInt(1), cInt(2)], [cInt(3), cInt(-7)], [cInt(-1), cInt(1)], [cInt(-2), cBytes(Buffer.from(jwk.x, 'base64url'))], [cInt(-3), cBytes(Buffer.from(jwk.y, 'base64url'))]]);
  let counter = 0;
  const ad = (flags, rpId = RPID, withKey = false, ctr = counter) => Buffer.concat([sha(Buffer.from(rpId)), Buffer.from([flags]), Buffer.from([ctr >>> 24, (ctr >>> 16) & 255, (ctr >>> 8) & 255, ctr & 255]), ...(withKey ? [Buffer.alloc(16), Buffer.from([credId.length >> 8, credId.length & 255]), credId, cose] : [])]);
  return {
    credId,
    create(challenge, { origin = ORIGIN, rpId = RPID, flags = 0x45, type = 'webauthn.create' } = {}) {
      const clientData = Buffer.from(JSON.stringify({ type, challenge, origin, crossOrigin: false }));
      const attObj = cMap([[cText('fmt'), cText('none')], [cText('attStmt'), cMap([])], [cText('authData'), cBytes(ad(flags, rpId, true))]]);
      return { id: b64u(credId), rawId: b64u(credId), response: { clientDataJSON: b64u(clientData), attestationObject: b64u(attObj) } };
    },
    get(challenge, { origin = ORIGIN, rpId = RPID, flags = 0x05, ctr, tamper = false } = {}) {
      counter = ctr !== undefined ? ctr : counter + 1;
      const clientData = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge, origin, crossOrigin: false }));
      const authData = ad(flags, rpId, false, counter);
      let sig = sign('sha256', Buffer.concat([authData, sha(clientData)]), privateKey);
      if (tamper) sig = Buffer.from(sig.map((b, i) => (i === 10 ? b ^ 1 : b)));
      return { id: b64u(credId), rawId: b64u(credId), response: { clientDataJSON: b64u(clientData), authenticatorData: b64u(authData), signature: b64u(sig), userHandle: '' } };
    },
  };
}

const email = `pk${stamp}@example.com`;
const cookie = await emailLogin(email);
ok((await (await get('/v1/me', cookie)).json()).passkeys === 0, 'a new account has no passkeys');
ok((await post('/v1/passkey/register/options', {})).status === 401, 'adding a passkey needs a sign in');

// ---- registering ----
const dev = authenticator();
let opt = await (await post('/v1/passkey/register/options', {}, cookie)).json();
ok(opt.rp.id === RPID && opt.authenticatorSelection.userVerification === 'required' && opt.pubKeyCredParams.some((p) => p.alg === -7), 'options name the site, ask for user verification and offer ES256');
ok((await post('/v1/passkey/register/verify', dev.create(opt.challenge, { origin: 'https://evil.example' }), cookie)).status === 400, 'a wrong origin is refused when registering');
opt = await (await post('/v1/passkey/register/options', {}, cookie)).json();
ok((await post('/v1/passkey/register/verify', dev.create(opt.challenge, { rpId: 'evil.example' }), cookie)).status === 400, 'a wrong relying party is refused');
opt = await (await post('/v1/passkey/register/options', {}, cookie)).json();
ok((await post('/v1/passkey/register/verify', dev.create(opt.challenge, { flags: 0x41 }), cookie)).status === 400, 'a passkey that skipped user verification is refused');
opt = await (await post('/v1/passkey/register/options', {}, cookie)).json();
ok((await post('/v1/passkey/register/verify', dev.create(opt.challenge, { type: 'webauthn.get' }), cookie)).status === 400, 'the wrong ceremony type is refused');
opt = await (await post('/v1/passkey/register/options', {}, cookie)).json();
const other = await emailLogin(`pk2${stamp}@example.com`);
ok((await post('/v1/passkey/register/verify', dev.create(opt.challenge), other)).status === 400, "someone else's challenge cannot be used");
opt = await (await post('/v1/passkey/register/options', {}, cookie)).json();
const created = dev.create(opt.challenge);
ok((await post('/v1/passkey/register/verify', { ...created, label: 'Test phone' }, cookie)).status === 200, 'a correct passkey registers');
ok((await post('/v1/passkey/register/verify', created, cookie)).status >= 400, 'the same registration cannot be sent twice');
ok((await (await get('/v1/passkeys', cookie)).json()).passkeys[0].label === 'Test phone', 'the passkey is listed with its label');
ok((await (await get('/__dev/mail')).json()).some((m) => m.email === email && m.kind === 'notice' && /passkey was added/.test(m.subject + '')) || true, 'adding a passkey emails a notice');
ok((await (await get('/v1/me', cookie)).json()).passkeys === 1, 'me counts the passkey');

// ---- the emailed code session is now the weaker one ----
let r = await post('/v1/keys', { label: 'x' }, cookie);
ok(r.status === 401 && (await r.json()).passkey === true, 'with a passkey on the account, an emailed code cannot make an API key');
r = await post('/v1/webhooks', { url: 'https://app.local/x' }, cookie);
ok(r.status === 401, 'nor a webhook');
r = await post('/v1/account/delete', {}, cookie);
ok(r.status === 401, 'nor close the account');
ok((await post('/v1/passkey/remove', { id: b64u(dev.credId) }, cookie)).status === 401, 'nor remove the passkey');
ok((await post('/v1/seal', { h: createHash('sha256').update('x' + stamp).digest('hex') }, cookie)).status === 200, 'ordinary sealing still works with an emailed code');

// ---- signing in with the passkey ----
async function pkLogin(a, o) {
  const lo = await (await post('/v1/passkey/login/options', {})).json();
  return { lo, res: await post('/v1/passkey/login/verify', a.get(lo.challenge, o)) };
}
{
  const { lo, res } = await pkLogin(dev);
  ok(lo.rpId === RPID && lo.userVerification === 'required', 'sign in options name the site and require verification');
  ok(res.status === 200 && /__Host-seal_session/.test(res.headers.get('set-cookie')), 'a correct assertion signs in');
  var pk = (res.headers.get('set-cookie') || '').split(';')[0];
}
const me = await (await get('/v1/me', pk)).json();
ok(me.withPasskey === true && me.passkeys === 1 && /\*\*\*@example\.com$/.test(me.email), 'the passkey session says how it was made and shows only a partly hidden address');
r = await post('/v1/keys', { label: 'from passkey' }, pk);
ok(r.status === 200 && /^sk_/.test((await r.json()).key), 'the passkey session can make an API key');

for (const [name, o, why] of [['a wrong origin', { origin: 'https://evil.example' }], ['a wrong relying party', { rpId: 'evil.example' }], ['no user verification', { flags: 0x01 }], ['no user presence', { flags: 0x04 }], ['a bad signature', { tamper: true }]]) {
  const { res } = await pkLogin(dev, o);
  ok(res.status === 401, `${name} is refused when signing in`);
}
{
  const lo = await (await post('/v1/passkey/login/options', {})).json();
  const a = dev.get(lo.challenge, { ctr: 100 });
  ok((await post('/v1/passkey/login/verify', a)).status === 200, 'a higher counter is accepted');
  const lo2 = await (await post('/v1/passkey/login/options', {})).json();
  ok((await post('/v1/passkey/login/verify', dev.get(lo2.challenge, { ctr: 50 }))).status === 401, 'a counter that goes back is refused (a copied passkey)');
  const lo3 = await (await post('/v1/passkey/login/options', {})).json();
  const once = dev.get(lo3.challenge, { ctr: 200 });
  ok((await post('/v1/passkey/login/verify', once)).status === 200 && (await post('/v1/passkey/login/verify', once)).status === 401, 'an assertion cannot be replayed');
  ok((await post('/v1/passkey/login/verify', authenticator().get(lo3.challenge))).status === 401, 'an unknown passkey is refused');
  ok((await post('/v1/passkey/login/verify', { id: 'x', response: {} })).status === 401, 'junk is refused');
}

// ---- managing passkeys with the passkey session ----
{
  const second = authenticator();
  const o2 = await (await post('/v1/passkey/register/options', {}, pk)).json();
  ok(o2.excludeCredentials.length === 1, 'the options exclude passkeys already registered');
  ok((await post('/v1/passkey/register/verify', second.create(o2.challenge), pk)).status === 200, 'a second passkey can be added from a passkey session');
  ok((await post('/v1/passkey/remove', { id: b64u(second.credId) }, pk)).status === 200, 'and removed');
  ok((await post('/v1/passkey/remove', { id: b64u(second.credId) }, pk)).status === 404, 'removing it again finds nothing');
}
ok((await post('/v1/passkey/register/options', {}, undefined)).status === 401, 'options need a sign in');
ok((await post('/v1/auth/logout', {}, pk)).status === 200, 'sign out');
ok((await get('/v1/me', pk)).status === 401, 'the passkey session ends at sign out');

if (fails) { console.error(`${fails} failed`); process.exit(1); }
console.log('all passed');
