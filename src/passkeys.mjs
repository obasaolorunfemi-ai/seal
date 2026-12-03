// Passkeys (WebAuthn level 2): sign in with a fingerprint, face or device PIN instead of an emailed code, and the stronger
// sign in that sensitive actions ask for once an account has one. A passkey cannot be phished or relayed to another site.
//
// What is checked on every use: the one time challenge we issued, the origin the browser reports, the relying party id hash,
// that the person was present and verified (a fingerprint, face or PIN), the signature, and that the counter never goes back.
// We ask for no attestation (the maker of the device is not our business), so only the public key is stored.
// Algorithms: ES256 (most devices), EdDSA and RS256 (some Windows and security key setups).
import { json, readJson, sameSiteJson, cleanText, clientIp, logEvent } from './http.mjs';
import { init } from './db.mjs';
import { userFrom, cookieFor, needStrong, isFresh, reauth, overLimit, notifyAuthChange } from './accounts.mjs';

const MAX_PER_ACCOUNT = 10;
const CHALLENGE_MS = 5 * 60 * 1000;
const enc = new TextEncoder();

const b64u = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = (s) => { const t = String(s).replace(/-/g, '+').replace(/_/g, '/'); const bin = atob(t + '='.repeat((4 - (t.length % 4)) % 4)); return Uint8Array.from(bin, (c) => c.charCodeAt(0)); };
const sha256 = async (data) => new Uint8Array(await crypto.subtle.digest('SHA-256', data));
const same = (a, b) => { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]; return d === 0; };

// ---- CBOR, only as much as WebAuthn needs (no indefinite lengths, no floats, no tags) ----
export function cborDecode(buf, start = 0, depth = 0) {
  if (depth > 8) throw new Error('cbor too deep');
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let o = start;
  const item = (d) => {
    if (d > 8) throw new Error('cbor too deep');
    const ib = buf[o++]; const mt = ib >> 5; const ai = ib & 31; let v;
    if (ai < 24) v = ai;
    else if (ai === 24) v = buf[o++];
    else if (ai === 25) { v = dv.getUint16(o); o += 2; }
    else if (ai === 26) { v = dv.getUint32(o); o += 4; }
    else if (ai === 27) { v = Number(dv.getBigUint64(o)); o += 8; }
    else throw new Error('cbor unsupported');
    if (mt === 0) return v;
    if (mt === 1) return -1 - v;
    if (mt === 2) { if (o + v > buf.length) throw new Error('cbor short'); const r = buf.slice(o, o + v); o += v; return r; }
    if (mt === 3) { if (o + v > buf.length) throw new Error('cbor short'); const r = new TextDecoder().decode(buf.slice(o, o + v)); o += v; return r; }
    if (mt === 4) { if (v > 64) throw new Error('cbor big'); const a = []; for (let i = 0; i < v; i++) a.push(item(d + 1)); return a; }
    if (mt === 5) { if (v > 64) throw new Error('cbor big'); const m = new Map(); for (let i = 0; i < v; i++) { const k = item(d + 1); m.set(k, item(d + 1)); } return m; }
    throw new Error('cbor unsupported');
  };
  const value = item(depth);
  return { value, end: o };
}

// authenticator data: rpIdHash (32) | flags (1) | counter (4) | [aaguid (16) | credIdLen (2) | credId | COSE key]
export function parseAuthData(ad) {
  if (ad.length < 37) throw new Error('short authData');
  const out = { rpIdHash: ad.slice(0, 32), flags: ad[32], counter: new DataView(ad.buffer, ad.byteOffset + 33, 4).getUint32(0) };
  out.up = !!(out.flags & 0x01); out.uv = !!(out.flags & 0x04); out.at = !!(out.flags & 0x40);
  if (out.at) {
    if (ad.length < 55) throw new Error('short attested data');
    const len = (ad[53] << 8) | ad[54];
    if (len < 16 || len > 1023 || 55 + len > ad.length) throw new Error('bad credential id');
    out.credId = ad.slice(55, 55 + len);
    out.cose = cborDecode(ad, 55 + len).value;
  }
  return out;
}

// COSE key to a public key we can store and later import: { alg, ...jwk fields }
export function coseToStored(cose) {
  if (!(cose instanceof Map)) throw new Error('bad key');
  const kty = cose.get(1), alg = cose.get(3);
  if (kty === 2 && (alg === -7 || alg === undefined) && cose.get(-1) === 1) {
    const x = cose.get(-2), y = cose.get(-3);
    if (!(x instanceof Uint8Array) || !(y instanceof Uint8Array) || x.length !== 32 || y.length !== 32) throw new Error('bad key');
    return { alg: -7, kty: 'EC', crv: 'P-256', x: b64u(x), y: b64u(y) };
  }
  if (kty === 1 && alg === -8 && cose.get(-1) === 6) {
    const x = cose.get(-2);
    if (!(x instanceof Uint8Array) || x.length !== 32) throw new Error('bad key');
    return { alg: -8, kty: 'OKP', crv: 'Ed25519', x: b64u(x) };
  }
  if (kty === 3 && alg === -257) {
    const n = cose.get(-1), e = cose.get(-2);
    if (!(n instanceof Uint8Array) || !(e instanceof Uint8Array) || n.length < 128 || n.length > 1024) throw new Error('bad key');
    return { alg: -257, kty: 'RSA', n: b64u(n), e: b64u(e) };
  }
  throw new Error('unsupported key type');
}

// ES256 signatures arrive as ASN.1 DER; WebCrypto wants the two 32 byte numbers joined.
function derToRaw(der) {
  let o = 0;
  const read = () => { const tag = der[o++]; let len = der[o++]; if (len & 0x80) { const n = len & 0x7f; len = 0; for (let i = 0; i < n; i++) len = (len << 8) | der[o++]; } return { tag, len }; };
  const seq = read(); if (seq.tag !== 0x30 || o + seq.len !== der.length) throw new Error('bad signature');
  const out = new Uint8Array(64);
  for (let part = 0; part < 2; part++) {
    const i = read(); if (i.tag !== 0x02 || i.len < 1 || o + i.len > der.length) throw new Error('bad signature');
    let v = der.slice(o, o + i.len); o += i.len;
    while (v.length > 32 && v[0] === 0) v = v.slice(1);
    if (v.length > 32) throw new Error('bad signature');
    out.set(v, part * 32 + (32 - v.length));
  }
  return out;
}

async function verifySignature(stored, signed, sig) {
  if (stored.alg === -7) {
    const key = await crypto.subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', x: stored.x, y: stored.y }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    return crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, derToRaw(sig), signed);
  }
  if (stored.alg === -8) {
    const key = await crypto.subtle.importKey('jwk', { kty: 'OKP', crv: 'Ed25519', x: stored.x }, { name: 'Ed25519' }, false, ['verify']);
    return crypto.subtle.verify({ name: 'Ed25519' }, key, sig, signed);
  }
  if (stored.alg === -257) {
    const key = await crypto.subtle.importKey('jwk', { kty: 'RSA', n: stored.n, e: stored.e, alg: 'RS256' }, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
    return crypto.subtle.verify({ name: 'RSASSA-PKCS1-v1_5' }, key, sig, signed);
  }
  return false;
}

// ---- challenges: random, one use, five minutes, tied to the purpose (and to the account when registering) ----
async function newChallenge(env, purpose, acct) {
  const c = b64u(crypto.getRandomValues(new Uint8Array(32)));
  await env.DB.prepare('INSERT INTO wa_challenges (c, purpose, acct, exp) VALUES (?1, ?2, ?3, ?4)').bind(c, purpose, acct, Date.now() + CHALLENGE_MS).run();
  if (Math.random() < 0.05) await env.DB.prepare('DELETE FROM wa_challenges WHERE exp < ?1').bind(Date.now()).run();
  return c;
}
async function takeChallenge(env, c, purpose) {
  return env.DB.prepare('DELETE FROM wa_challenges WHERE c = ?1 AND purpose = ?2 AND exp > ?3 RETURNING acct').bind(String(c), purpose, Date.now()).first();
}

// The page origin the browser must report, and the relying party id. In production they come from the address the person used.
// RP_ORIGIN pins them for local testing only (wrangler dev rewrites the host of a Worker that has a custom domain).
const originOf = (request, env) => (env.RP_ORIGIN ? new URL(env.RP_ORIGIN).origin : new URL(request.url).origin);
const rpIdOf = (request, env) => new URL(originOf(request, env)).hostname;

// Checks the part of clientDataJSON that is the same for both ceremonies. Returns the parsed object or null.
function checkClientData(clientDataBytes, type, request, env) {
  let cd;
  try { cd = JSON.parse(new TextDecoder().decode(clientDataBytes)); } catch { return null; }
  if (!cd || cd.type !== type || cd.origin !== originOf(request, env) || typeof cd.challenge !== 'string') return null;
  if (cd.crossOrigin === true) return null;
  return cd;
}

export async function handlePasskeys(request, env, path) {
  await init(env.DB);
  const rpId = rpIdOf(request, env);

  if (path === '/v1/passkeys' && request.method === 'GET') {
    const user = await userFrom(request, env);
    if (!user) return json(401, { error: 'Sign in first.' });
    const rows = (await env.DB.prepare('SELECT id, label, created, last_used FROM passkeys WHERE acct = ?1 ORDER BY created').bind(user.id).all()).results || [];
    return json(200, { passkeys: rows.map((r) => ({ id: r.id, label: r.label, created: r.created, lastUsed: r.last_used || null })) });
  }
  if (request.method !== 'POST') return json(405, { error: 'Method not allowed.' });
  if (!sameSiteJson(request)) return json(403, { error: 'Not allowed.' });
  const body = await readJson(request, 16384);
  if (!body) return json(400, { error: 'Bad request.' });

  // ---- add a passkey (needs a recent sign in, and the passkey sign in if there is already one) ----
  if (path === '/v1/passkey/register/options') {
    const user = await userFrom(request, env);
    if (!user) return json(401, { error: 'Sign in first.' });
    if (!isFresh(user)) return reauth();
    const weak = await needStrong(env, user); if (weak) return weak;
    const have = (await env.DB.prepare('SELECT id FROM passkeys WHERE acct = ?1').bind(user.id).all()).results || [];
    if (have.length >= MAX_PER_ACCOUNT) return json(409, { error: `You can have ${MAX_PER_ACCOUNT} passkeys. Remove one first.` });
    const challenge = await newChallenge(env, 'register', user.id);
    return json(200, {
      challenge, rp: { id: rpId, name: 'Seal' },
      user: { id: b64u(enc.encode(user.id)), name: user.email, displayName: user.email },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -8 }, { type: 'public-key', alg: -257 }],
      authenticatorSelection: { residentKey: 'required', requireResidentKey: true, userVerification: 'required' },
      attestation: 'none', timeout: 120000,
      excludeCredentials: have.map((r) => ({ type: 'public-key', id: r.id })),
    });
  }

  if (path === '/v1/passkey/register/verify') {
    const user = await userFrom(request, env);
    if (!user) return json(401, { error: 'Sign in first.' });
    if (!isFresh(user)) return reauth();
    const weak = await needStrong(env, user); if (weak) return weak;
    const bad = () => json(400, { error: 'That passkey could not be added. Try again.' });
    try {
      const r = body.response || {};
      const clientData = unb64u(r.clientDataJSON || '');
      const cd = checkClientData(clientData, 'webauthn.create', request, env);
      if (!cd) return bad();
      const taken = await takeChallenge(env, cd.challenge, 'register');
      if (!taken || taken.acct !== user.id) return bad();
      const att = cborDecode(unb64u(r.attestationObject || '')).value;
      if (!(att instanceof Map)) return bad();
      const authData = att.get('authData');
      if (!(authData instanceof Uint8Array)) return bad();
      const ad = parseAuthData(authData);
      if (!same(ad.rpIdHash, await sha256(enc.encode(rpId)))) return bad();
      if (!ad.up || !ad.uv || !ad.at) return json(400, { error: 'This passkey must ask for your fingerprint, face or PIN.' });
      const id = b64u(ad.credId);
      if (body.id && body.id !== id) return bad();
      const stored = coseToStored(ad.cose);
      const count = (await env.DB.prepare('SELECT COUNT(*) AS n FROM passkeys WHERE acct = ?1').bind(user.id).first()).n;
      if (count >= MAX_PER_ACCOUNT) return json(409, { error: `You can have ${MAX_PER_ACCOUNT} passkeys.` });
      const ins = await env.DB.prepare('INSERT OR IGNORE INTO passkeys (id, acct, pub, counter, label, created) VALUES (?1, ?2, ?3, ?4, ?5, ?6)')
        .bind(id, user.id, JSON.stringify(stored), ad.counter, cleanText(body.label, 40) || 'Passkey', new Date().toISOString()).run();
      if (!(ins.meta && ins.meta.changes)) return json(409, { error: 'That passkey is already registered.' });
      logEvent('passkey_added', { acct: user.id });
      await notifyAuthChange(env, user, 'A passkey was added to your Seal account.');
      return json(200, { ok: true, id });
    } catch { return bad(); }
  }

  // ---- sign in with a passkey (no email needed: the passkey names the account) ----
  if (path === '/v1/passkey/login/options') {
    if (await overLimit(env, 'pk-opt-ip', clientIp(request), 60)) return json(429, { error: 'Too many tries. Try again in an hour.' });
    const challenge = await newChallenge(env, 'login', '');
    return json(200, { challenge, rpId, userVerification: 'required', timeout: 120000 });
  }

  if (path === '/v1/passkey/login/verify') {
    if (await overLimit(env, 'pk-verify-ip', clientIp(request), 60)) return json(429, { error: 'Too many tries. Try again in an hour.' });
    const fail = (why) => { logEvent('passkey_login_failed', { why }); return json(401, { error: 'That passkey did not work. Try again, or use an emailed code.' }); };
    try {
      const r = body.response || {};
      const id = String(body.id || '');
      const row = id ? await env.DB.prepare('SELECT * FROM passkeys WHERE id = ?1').bind(id).first() : null;
      if (!row) return fail('unknown');
      const clientData = unb64u(r.clientDataJSON || '');
      const cd = checkClientData(clientData, 'webauthn.get', request, env);
      if (!cd) return fail('client_data');
      if (!(await takeChallenge(env, cd.challenge, 'login'))) return fail('challenge');
      const authData = unb64u(r.authenticatorData || '');
      const ad = parseAuthData(authData);
      if (!same(ad.rpIdHash, await sha256(enc.encode(rpId)))) return fail('rp');
      if (!ad.up || !ad.uv) return fail('presence');
      const signed = new Uint8Array([...authData, ...(await sha256(clientData))]);
      if (!(await verifySignature(JSON.parse(row.pub), signed, unb64u(r.signature || '')))) return fail('signature');
      // a counter that does not go up means the passkey may have been copied
      if ((ad.counter !== 0 || row.counter !== 0) && ad.counter <= row.counter) { logEvent('passkey_clone_suspected', { acct: row.acct }); return fail('counter'); }
      const acct = await env.DB.prepare('SELECT email, epoch FROM accounts WHERE id = ?1').bind(row.acct).first();
      if (!acct) return fail('account');
      await env.DB.prepare('UPDATE passkeys SET counter = ?2, last_used = ?3 WHERE id = ?1').bind(id, ad.counter, new Date().toISOString()).run();
      logEvent('login', { acct: row.acct, via: 'passkey' });
      // Only a partly hidden address is stored, so a passkey session carries that form. Sealing already shows only that form.
      return json(200, { ok: true, email: acct.email }, { 'Set-Cookie': await cookieFor(env, row.acct, acct.email, acct.epoch, 'pk') });
    } catch { return fail('error'); }
  }

  if (path === '/v1/passkey/remove') {
    const user = await userFrom(request, env);
    if (!user) return json(401, { error: 'Sign in first.' });
    if (!isFresh(user)) return reauth();
    const weak = await needStrong(env, user); if (weak) return weak;
    const r = await env.DB.prepare('DELETE FROM passkeys WHERE id = ?1 AND acct = ?2').bind(String(body.id || ''), user.id).run();
    if (r.meta && r.meta.changes) { logEvent('passkey_removed', { acct: user.id }); await notifyAuthChange(env, user, 'A passkey was removed from your Seal account.'); }
    return r.meta && r.meta.changes ? json(200, { ok: true }) : json(404, { error: 'No such passkey.' });
  }
  return json(404, { error: 'Not found.' });
}
