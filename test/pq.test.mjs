// Post quantum signatures: ML-DSA-65 co-signs seals, ML-DSA-65 and SLH-DSA sign checkpoints, and the break date rule.
//   node test/pq.test.mjs                        offline
//   node test/pq.test.mjs http://localhost:8787   also against the Worker (PQ_SIGN=1 and PQ_PRIVATE_KEY in .dev.vars)
import { generate, publicJwk, ALG_ML, ALG_SLH, signSealPq, assessSealPq, pqNoteLine, verifyPqNote, signBytes, verifyBytes } from '../lib/pq.js';
import { signSeal3, sealFromJws, makeSidecar, scanSidecar, sha256Hex, b64u } from '../lib/seal.js';
import { signNote } from '../lib/note.js';

let fails = 0;
const ok = (c, m) => { if (!c) { fails++; console.error('FAIL', m); } else console.log('ok  ', m); };

// keys: a classical seal key, a post quantum seal key, a backup
const pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
const priv = b64u(new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey)));
const jwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
const ml = generate(ALG_ML), slh = generate(ALG_SLH);
const keys = [
  { kid: 'k1', purpose: 'seal', jwk: { kty: jwk.kty, crv: jwk.crv, x: jwk.x } },
  { kid: 'pq1', purpose: 'seal-pq', jwk: publicJwk(ALG_ML, ml.pub) },
  { kid: 'slh1', purpose: 'log-pq-backup', jwk: publicJwk(ALG_SLH, slh.pub) },
];

// ---- primitives ----
{
  const m = new TextEncoder().encode('hello');
  for (const g of [ml, slh]) {
    const sig = signBytes(g.alg, g.secret, m);
    ok(verifyBytes(g.alg, g.pub, m, sig) && !verifyBytes(g.alg, g.pub, new TextEncoder().encode('hellp'), sig), `${g.alg}: signs, verifies, and rejects a changed message`);
  }
  ok(!verifyBytes(ALG_ML, generate(ALG_ML).pub, m, signBytes(ALG_ML, ml.secret, m)), 'ML-DSA-65: another key does not verify');
}

// ---- a seal with a co-signature ----
const bytes = new TextEncoder().encode('a file to seal');
const h = await sha256Hex(bytes);
const mk = async (extra = {}) => {
  const jws = await signSeal3({ p: 'user', id: 'S-PQTEST0000000001', h, t: '2026-12-03T10:00:00.000Z', kid: 'k1', by: 'p***@x.org', k: 'file', ...extra }, priv);
  return { ...sealFromJws(jws), pq: signSealPq(jws, ml.secret, 'pq1') };
};
const seal = await mk();
ok(assessSealPq(seal.jws, seal.pq, keys).state === 'valid', 'the post quantum co-signature verifies against the published key');
ok(assessSealPq(seal.jws, '', keys).state === 'absent', 'no co-signature is reported as absent');
{
  const other = await mk({ h: await sha256Hex(new TextEncoder().encode('other')) });
  ok(assessSealPq(seal.jws, other.pq, keys).state === 'invalid', 'a co-signature over a different payload is invalid');
  const bad = seal.pq.slice(0, -4) + (seal.pq.endsWith('AAAA') ? 'BBBB' : 'AAAA');
  ok(assessSealPq(seal.jws, bad, keys).state === 'invalid', 'a damaged co-signature is invalid');
  ok(assessSealPq(seal.jws, seal.pq, keys.filter((k) => k.kid !== 'pq1')).state === 'unknown-key', 'an unlisted post quantum key is unknown');
  const retired = keys.map((k) => (k.kid === 'pq1' ? { ...k, notAfter: '2026-01-01T00:00:00Z' } : k));
  ok(assessSealPq(seal.jws, seal.pq, retired).state === 'invalid', 'a seal made after the post quantum key was retired is refused');
}

// ---- the verification rule, through a sidecar certificate ----
const classicalKeys = keys;
const side = makeSidecar(seal, 'a.txt', bytes.length);
const strippedSide = { ...side }; delete strippedSide.pq;
const anchoredBefore = { registered: true, h, revoked: false, anchored: { via: 'bitcoin', day: '2026-12-03', at: '2026-12-05T00:00:00Z' } };
const anchoredAfter = { registered: true, h, revoked: false, anchored: { via: 'bitcoin', day: '2026-12-20', at: '2026-12-22T00:00:00Z' } };
const notAnchored = { registered: true, h, revoked: false, anchored: null };
const run = (sc, rec, policy) => scanSidecar(bytes, sc, { keys: classicalKeys, lookup: async () => rec, policy });
const POLICY = { classicalTrustedUntil: '2026-12-10T00:00:00Z' };
ok((await run(side, notAnchored, undefined)).status === 'genuine', 'with no break date, a seal is genuine as before');
ok((await run(strippedSide, notAnchored, undefined)).status === 'genuine', 'with no break date, a classical only seal is genuine as before');
{
  const r = await run(side, notAnchored, POLICY);
  ok(r.status === 'genuine' && r.checks.pq === 'valid' && /post quantum/.test(r.message), 'after a declared break, a seal with a valid post quantum signature is genuine');
}
ok((await run(strippedSide, anchoredBefore, POLICY)).status === 'genuine', 'after a break, a classical only seal anchored before the break date is genuine');
{
  const r = await run(strippedSide, anchoredBefore, POLICY);
  ok(r.checks.anchoredBeforeBreak === true, '...and says why');
}
ok((await run(strippedSide, anchoredAfter, POLICY)).status === 'classical-only', 'after a break, a classical only seal anchored after the break date is not trusted');
ok((await run(strippedSide, notAnchored, POLICY)).status === 'classical-only', 'nor one that is not anchored at all (a forger cannot get an entry into an anchored log after the fact)');
ok((await run(strippedSide, { registered: true, h, revoked: false }, POLICY)).status === 'classical-only', 'nor one the registry cannot place in time');
ok((await scanSidecar(bytes, strippedSide, { keys: classicalKeys, policy: POLICY })).status === 'classical-only', 'offline, with no log evidence, a classical only seal is not trusted after a break');
ok((await scanSidecar(bytes, { ...side, pq: side.pq.slice(0, -4) + (side.pq.endsWith('AAAA') ? 'BBBB' : 'AAAA') }, { keys: classicalKeys })).status === 'altered', 'a damaged post quantum signature makes the seal altered, even with no break date');

// ---- a product's PDF (hidden text seal) carries the co-signature too ----
{
  const PDFLib = await import('pdf-lib');
  const { embed, scan } = await import('../lib/seal.js');
  const text = 'FIELDSTONE REPORT ' + Date.now();
  const jws = await signSeal3({ p: 'fieldstone', id: 'FST-2026-PQPDF-aaaaaaaa', h: await sha256Hex(new TextEncoder().encode(text)), t: new Date().toISOString(), kid: 'k1', k: 'payload' }, priv);
  const prodSeal = { ...sealFromJws(jws), pq: signSealPq(jws, ml.secret, 'pq1') };
  const doc = await PDFLib.PDFDocument.create(); doc.addPage().drawText('report');
  const pdf = await embed(new Uint8Array(await doc.save()), { seal: prodSeal, payload: text }, PDFLib);
  const r = await scan(pdf, { PDFLib, keys });
  ok(r.status === 'genuine' && r.checks.pq === 'valid', 'a product PDF carries the post quantum signature, and the scanner checks it');
  const plainSeal = sealFromJws(jws);
  const pdf2 = await embed(new Uint8Array(await (async () => { const d = await PDFLib.PDFDocument.create(); d.addPage(); return d.save(); })()), { seal: plainSeal, payload: text }, PDFLib);
  const r2 = await scan(pdf2, { PDFLib, keys, policy: { classicalTrustedUntil: '2026-12-10T00:00:00Z' } });
  ok(r2.status === 'classical-only', 'a product PDF with no co-signature is not trusted after a declared break unless it was anchored earlier');
}

// ---- checkpoints ----
{
  const origin = 'seal.extrafemi.com/log';
  const body = `${origin}\n42\n${btoa('r'.repeat(32))}\n`;
  const edKey = { kid: 'log1', pub: new Uint8Array(32), privateKey: pair.privateKey };
  let note = null;
  try { note = await signNote(body, 'seal.extrafemi.com', edKey.pub, edKey.privateKey); } catch { note = body + '\n'; }
  let full = (note.endsWith('\n') ? note : note + '\n');
  if (!full.includes('\n\n')) full = body + '\n';
  full += await pqNoteLine(ALG_ML, 'seal.extrafemi.com', ml.secret, ml.pub, body);
  full += await pqNoteLine(ALG_SLH, 'seal.extrafemi.com', slh.secret, slh.pub, body);
  const pqKeys = keys.filter((k) => k.jwk.alg === ALG_ML || k.jwk.alg === ALG_SLH);
  const got = await verifyPqNote(full, 'seal.extrafemi.com', pqKeys);
  ok(got.length === 2 && got.some((g) => g.alg === ALG_ML) && got.some((g) => g.alg === ALG_SLH), 'a checkpoint carries both post quantum signatures and both verify');
  ok((await verifyPqNote(full.replace('\n42\n', '\n43\n'), 'seal.extrafemi.com', pqKeys)).length === 0, 'a changed checkpoint body fails both');
  ok((await verifyPqNote(full, 'other.example', pqKeys)).length === 0, 'a different log name fails');
  ok((await verifyPqNote(full, 'seal.extrafemi.com', [pqKeys[0]])).length === 1, 'with only the ML-DSA key known, only that signature counts');
}

// ---- the published keys document ----
{
  const doc = JSON.parse((await import('node:fs')).readFileSync('keys.json', 'utf8'));
  ok(doc.keys.some((k) => k.jwk.alg === ALG_ML && k.purpose === 'seal-pq') && doc.keys.some((k) => k.jwk.alg === ALG_SLH), 'keys.json lists the ML-DSA and SLH-DSA public keys');
  ok(doc.policy && 'classicalTrustedUntil' in doc.policy, 'and the break date policy (empty until a break is declared)');
  ok(!doc.keys.filter((k) => (k.purpose || 'seal') === 'seal').some((k) => k.jwk.alg), 'the post quantum keys are not mistaken for seal signing keys');
}

// ---- against the Worker ----
const BASE = process.argv[2];
if (BASE) {
  const H = (cookie) => ({ 'content-type': 'application/json', origin: BASE, ...(cookie ? { cookie } : {}) });
  const post = (p, b, c) => fetch(BASE + p, { method: 'POST', headers: H(c), body: JSON.stringify(b) });
  const email = `pq${Date.now()}@example.com`;
  await post('/v1/auth/request', { email });
  const code = (await (await fetch(BASE + '/__dev/mail')).json()).filter((m) => m.email === email).pop().code;
  const login = await post('/v1/auth/verify', { email, code });
  const cookie = (login.headers.get('set-cookie') || '').split(';')[0];
  const doc = await (await fetch(BASE + '/.well-known/seal-keys.json')).json();
  const fh = await sha256Hex(new TextEncoder().encode('worker pq ' + Date.now()));
  const res = await (await post('/v1/seal', { h: fh }, cookie)).json();
  ok(!!res.seal && typeof res.seal.pq === 'string', 'the Worker returns a post quantum co-signature with the seal');
  ok(assessSealPq(res.seal.jws, res.seal.pq, doc.keys).state === 'valid', 'and it verifies against the keys the Worker publishes');
  const rec = await (await fetch(`${BASE}/v1/lookup?p=user&id=${res.seal.id}`)).json();
  ok(rec.pq === true && 'anchored' in rec, 'the registry record says it has a post quantum signature and carries the anchor evidence field');
  const r2 = await scanSidecar(new TextEncoder().encode('x'), { ...makeSidecar(res.seal, 'x', 1), file: 'x' }, { keys: doc.keys, lookup: async () => rec, policy: doc.policy });
  ok(r2.status === 'altered', 'a seal for different bytes is still altered (the content check is unchanged)');
  const st = await (await fetch(BASE + '/v1/status')).json();
  ok(st.checks.postQuantum && st.checks.postQuantum.sealing === true, 'the status page says post quantum signing is on');
  // the checkpoint for a day made while signing was on carries the signatures
  const today = new Date().toISOString().slice(0, 10);
  await new Promise((r) => setTimeout(r, 4000));   // the day's anchoring and signing run after the answer
  const d = await (await fetch(`${BASE}/log/daily/${today}`)).json();
  if (d.pqSignatures && d.pqSignatures.length) {
    const v = await verifyPqNote(d.cosignedNote, 'seal.extrafemi.com', doc.keys.filter((k) => k.jwk && (k.jwk.alg === ALG_ML || k.jwk.alg === ALG_SLH)));
    ok(v.length === d.pqSignatures.length && v.length >= 1, 'today\'s checkpoint carries post quantum signatures that verify');
  } else console.log('skip: today\'s checkpoint was made before post quantum signing was switched on');
}

if (fails) { console.error(`${fails} failed`); process.exit(1); }
console.log('all passed');
