// The standard shaped doors: keys as a JWKS (RFC 7517) and a DID document, a seal as a W3C verifiable
// credential (VC JOSE COSE), a signed list of withdrawn seals, the transparency log endpoints, and
// security.txt (RFC 9116).
import KEYS from '../keys.json';
import { activeSealKid, logSigner, pqSealSigner, slhSigner } from './keys.mjs';
import { signJws, canonicalize, ISSUER, unb64u } from '../lib/seal.js';
import { json, CORS, SAFE } from './http.mjs';
import { init } from './db.mjs';
import { publicRecord } from './seals.mjs';
import { recentAlerts } from './abuse.mjs';
import { witnessesOf } from './witness.mjs';
import { currentCheckpoint, inclusionProof, consistencyProof, logSize, rootAt, dailyList, daily, ensureDaily, unb64 } from './log.mjs';

const PUBLIC = { ...CORS, 'Cache-Control': 'public, max-age=300' };
const SITE = 'https://seal.extrafemi.com';
const ID_RE = /^[A-Za-z0-9:_.-]{3,80}$/;
const text = (body, type = 'text/plain; charset=utf-8', extra) => new Response(body, { headers: { 'Content-Type': type, ...SAFE, ...CORS, ...(extra || {}) } });

export const jwks = () => json(200, { keys: KEYS.keys.map((k) => ({ ...k.jwk, kid: k.kid, use: 'sig', alg: 'EdDSA', purpose: k.purpose || 'seal', ...(k.notAfter ? { notAfter: k.notAfter } : {}) })) }, { ...PUBLIC, 'Cache-Control': 'public, max-age=3600' });

export const didDocument = () => json(200, {
  '@context': ['https://www.w3.org/ns/did/v1', 'https://w3id.org/security/suites/jws-2020/v1'],
  id: ISSUER,
  verificationMethod: KEYS.keys.map((k) => ({ id: `${ISSUER}#${k.kid}`, type: 'JsonWebKey2020', controller: ISSUER, publicKeyJwk: k.jwk })),
  // only seal keys may assert; the log key signs transparency log checkpoints and appears as a verification method only
  assertionMethod: KEYS.keys.filter((k) => (k.purpose || 'seal') === 'seal' && !k.notAfter).map((k) => `${ISSUER}#${k.kid}`),
}, { ...PUBLIC, 'Content-Type': 'application/did+json' });

export function securityTxt() {
  const expires = new Date(Date.now() + 300 * 864e5).toISOString().replace(/\.\d+Z$/, 'Z');
  return text([
    'Contact: https://extrafemi.com/contact',
    `Expires: ${expires}`,
    'Preferred-Languages: en',
    `Canonical: ${SITE}/.well-known/security.txt`,
    `Policy: ${SITE}/security`,
    `Acknowledgments: ${SITE}/security#thanks`,
    '',
  ].join('\n'));
}

// A seal as a W3C Verifiable Credential 2.0, secured as a JWT (typ vc+jwt) so a standard wallet or verifier can read it.
export async function credential(url, env) {
  const p = url.searchParams.get('p') || 'user', id = url.searchParams.get('id');
  if (!ID_RE.test(id || '')) return json(400, { error: 'Send id.' }, CORS);
  await init(env.DB);
  const row = await env.DB.prepare('SELECT * FROM seals WHERE p = ?1 AND id = ?2').bind(p, id).first();
  if (!row) return json(404, { error: 'No such seal.' }, CORS);
  if (!env.SEAL_PRIVATE_KEY) return json(503, { error: 'Signing is not set up.' }, CORS);
  const rec = await publicRecord(env, row);
  const vc = {
    '@context': ['https://www.w3.org/ns/credentials/v2'],
    id: `${SITE}/v/${id}`,
    type: ['VerifiableCredential', 'SealCredential'],
    issuer: ISSUER,
    validFrom: rec.t,
    credentialSubject: { id: `urn:sha256:${rec.h}`, sealId: rec.id, sealedBy: rec.p === 'user' ? rec.by : rec.p, ...(rec.title ? { title: rec.title } : {}), ...(rec.domains.length ? { verifiedDomains: rec.domains } : {}) },
    credentialStatus: { type: 'SealRevocationList', id: `${SITE}/v1/revoked`, statusPurpose: 'revocation' },
  };
  const kid = activeSealKid(env);
  const jwt = await signJws({ kid, typ: 'vc+jwt', cty: 'vc' }, vc, env.SEAL_PRIVATE_KEY);
  return json(200, { credential: jwt, vc, revoked: rec.revoked }, CORS);
}

// A signed list of withdrawn seals. Download it, check it offline, and no one learns which seal you were looking at.
export async function revoked(env) {
  await init(env.DB);
  if (!env.SEAL_PRIVATE_KEY) return json(503, { error: 'Signing is not set up.' }, CORS);
  const rows = ((await env.DB.prepare('SELECT p, id FROM seals WHERE revoked = 1 ORDER BY t DESC LIMIT 5000').all()).results || []).map((r) => `${r.p}:${r.id}`);
  const kid = activeSealKid(env);
  const jws = await signJws({ kid, typ: 'application/seal-revocations+jws' }, { v: 1, iss: ISSUER, iat: Math.floor(Date.now() / 1000), revoked: rows }, env.SEAL_PRIVATE_KEY);
  return text(jws, 'application/jose; charset=utf-8', { 'Cache-Control': 'public, max-age=300' });
}

// ---- the log ----
export async function logRoutes(request, env, url, path, ctx) {
  await init(env.DB);
  if (!env.SEAL_PRIVATE_KEY) return json(503, { error: 'Signing is not set up.' }, CORS);
  await ensureDaily(env, ctx);

  if (path === '/log/key') { const s = await logSigner(env); return json(200, { name: 'seal.extrafemi.com', kid: s.kid, purpose: s.purpose, publicKey: btoa(String.fromCharCode(...s.pub)) }, PUBLIC); }
  if (path === '/log/checkpoint') return text((await currentCheckpoint(env)).note, 'text/plain; charset=utf-8', { 'Cache-Control': 'no-store' });

  if (path === '/v1/log/proof') {
    const p = url.searchParams.get('p') || 'user', id = url.searchParams.get('id');
    if (!ID_RE.test(id || '')) return json(400, { error: 'Send id.' }, CORS);
    const row = await env.DB.prepare('SELECT log_idx, jws FROM seals WHERE p = ?1 AND id = ?2').bind(p, id).first();
    if (!row || row.log_idx < 0) return json(404, { error: 'That seal is not in the log.' }, CORS);
    const cp = await currentCheckpoint(env);
    return json(200, { index: row.log_idx, size: cp.size, root: cp.root, leaf: 'RFC 6962 leaf hash of the seal JWS: SHA 256(0x00 || jws)', path: await inclusionProof(env, row.log_idx, cp.size), checkpoint: cp.note, jws: row.jws }, CORS);
  }
  if (path === '/v1/log/consistency') {
    const from = Number(url.searchParams.get('from')), to = Number(url.searchParams.get('to')) || (await logSize(env));
    if (!(from >= 1 && from <= to && to <= (await logSize(env)))) return json(400, { error: 'Send from and to, with 1 <= from <= to <= size.' }, CORS);
    return json(200, { from, to, fromRoot: await rootAt(env, from), toRoot: await rootAt(env, to), path: await consistencyProof(env, from, to) }, CORS);
  }
  if (path === '/log/witnesses') return json(200, { witnesses: witnessesOf(env).map((w) => ({ name: w.name, url: w.url, publicKey: w.publicKey })) }, PUBLIC);
  if (path === '/log/leaves') {
    // The whole log, page by page: anyone can rebuild the tree from these and check it against a signed checkpoint.
    const start = Math.max(0, Number(url.searchParams.get('start')) || 0), limit = Math.min(1000, Math.max(1, Number(url.searchParams.get('limit')) || 500));
    const size = await logSize(env);
    const rows = (await env.DB.prepare('SELECT log_idx AS idx, jws FROM seals WHERE log_idx >= ?1 AND log_idx < ?2 ORDER BY log_idx').bind(start, Math.min(size, start + limit)).all()).results || [];
    return json(200, { size, start, leaves: rows.map((r) => ({ index: r.idx, jws: r.jws })), next: start + rows.length < size ? start + rows.length : null }, { ...CORS, 'Cache-Control': 'public, max-age=30' });
  }
  if (path === '/log/daily') return json(200, { days: await dailyList(env) }, PUBLIC);
  const m = /^\/log\/daily\/(\d{4}-\d\d-\d\d)(?:\.(ots|tsr))?$/.exec(path);
  if (m) {
    const d = await daily(env, m[1]);
    if (!d) return json(404, { error: 'No checkpoint for that day.' }, CORS);
    if (m[2] === 'ots') return d.anchors.ots ? text(unb64(d.anchors.ots.ots), 'application/vnd.opentimestamps.v1', { 'Content-Disposition': `attachment; filename="seal-log-${m[1]}.ots"` }) : json(404, { error: 'Not anchored yet.' }, CORS);
    if (m[2] === 'tsr') {
      const t = (d.anchors.tsr || []).find((x) => x.tsa === (url.searchParams.get('tsa') || 'freetsa.org')) || (d.anchors.tsr || [])[0];
      return t ? text(unb64(t.tsr), 'application/timestamp-reply', { 'Content-Disposition': `attachment; filename="seal-log-${m[1]}-${t.tsa}.tsr"` }) : json(404, { error: 'Not stamped yet.' }, CORS);
    }
    return json(200, { day: d.day, size: d.size, root: d.root, checkpoint: d.note, cosigned: (d.cosigs || '').split('\n').filter(Boolean).map((l) => l.split(' ')[1]), cosignedNote: (d.cosigs || d.pq) ? d.note.replace(/\n+$/, '') + '\n' + (d.cosigs || '') + (d.pq || '') : null, pqSignatures: (d.pq || '').split('\n').filter(Boolean).map((l) => l.split(' ')[1]), timestamps: (d.anchors.tsr || []).map((t) => ({ tsa: t.tsa, genTime: t.genTime })), opentimestamps: d.anchors.ots ? (d.anchors.ots.bitcoin && d.anchors.ots.bitcoin.length ? { status: 'bitcoin', blocks: d.anchors.ots.bitcoin } : { status: 'pending' }) : null, digest: d.anchors.digest || null,
      verify: 'The time stamps and the .ots file are over SHA 256 of the checkpoint body (the first three lines of the note). See /spec.' }, PUBLIC);
  }
  return json(404, { error: 'Not found.' }, CORS);
}

// A small status badge for a seal, as an SVG you can put in a page or a README: ![seal](https://seal.extrafemi.com/badge/S-XXXX.svg)
const esc = (x) => String(x).replace(/[<>&"']/g, (c) => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;', "'": '&#39;' }[c]));
export async function badge(env, id) {
  await init(env.DB);
  const row = /^[A-Za-z0-9:_.-]{3,80}$/.test(id) ? await env.DB.prepare("SELECT t, revoked FROM seals WHERE p = 'user' AND id = ?1").bind(id).first() : null;
  const [label, colour] = !row ? ['Not found', '#6a6862'] : row.revoked ? ['Withdrawn', '#b3261e'] : ['Sealed ' + new Date(row.t).toISOString().slice(0, 10), '#14633a'];
  const w1 = 52, w2 = 12 + label.length * 6.4;
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${w1 + w2}" height="22" role="img" aria-label="Seal: ${esc(label)}"><title>Seal: ${esc(label)}</title><rect width="${w1}" height="22" fill="#101010"/><rect x="${w1}" width="${w2}" height="22" fill="${colour}"/><g fill="#fff" font-family="Helvetica,Arial,sans-serif" font-size="11" font-weight="700"><text x="8" y="15">SEAL</text><text x="${w1 + 6}" y="15" font-weight="400">${esc(label)}</text></g></svg>`;
  return new Response(svg, { headers: { 'Content-Type': 'image/svg+xml', 'Cache-Control': 'public, max-age=300', ...SAFE, 'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'", ...CORS } });
}

// Public health: enough to tell whether sealing and checking work, nothing private.
export async function status(env) {
  const checks = {};
  let ok = true;
  const t0 = Date.now();
  try { await init(env.DB); const n = await logSize(env); const last = await env.DB.prepare('SELECT day, size, anchors, cosigs FROM checkpoints ORDER BY day DESC LIMIT 1').first();
    checks.database = { ok: true, ms: Date.now() - t0 };
    checks.log = { ok: true, size: n, lastCheckpointDay: last ? last.day : null };
    if (last) { const a = JSON.parse(last.anchors || '{}'); checks.anchors = { ok: (a.tsr || []).length > 0 || last.day === new Date().toISOString().slice(0, 10), timestamps: (a.tsr || []).length, opentimestamps: a.ots ? (a.ots.bitcoin && a.ots.bitcoin.length ? 'bitcoin' : 'pending') : 'none', witnesses: (last.cosigs || '').split('\n').filter(Boolean).length }; }
  } catch (e) { checks.database = { ok: false }; ok = false; }
  try { const s = await logSigner(env); checks.signing = { ok: !!env.SEAL_PRIVATE_KEY, logKey: s.kid, logKeyPurpose: s.purpose, activeSealKey: activeSealKid(env) }; if (!env.SEAL_PRIVATE_KEY) ok = false; } catch { checks.signing = { ok: false }; ok = false; }
  try { checks.attention = { alertsLastHour: await recentAlerts(env) }; } catch { /* the table may not exist yet */ }
  checks.postQuantum = { sealing: !!pqSealSigner(env), checkpoints: !!pqSealSigner(env), hashBackup: !!slhSigner(env) };
  checks.mail = { ok: !!((env.RESEND_API_KEY && env.MAIL_FROM) || env.MAIL_MOCK === '1') };
  if (!checks.mail.ok) ok = false;
  if (checks.anchors && !checks.anchors.ok) ok = false;
  return json(ok ? 200 : 503, { ok, time: new Date().toISOString(), checks }, { ...CORS, 'Cache-Control': 'no-store' });
}
