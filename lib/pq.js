// Post quantum signatures next to the Ed25519 ones.
//   ML-DSA-65 (FIPS 204, lattice based) co-signs every seal and every daily log checkpoint.
//   SLH-DSA-SHA2-128f (FIPS 205, hash based) is the backup for the checkpoints: it rests only on SHA 256, so it stays sound even if
//   the lattice assumptions behind ML-DSA fall. It is slow (about 40 ms to sign), so it is optional and used once a day.
// A seal's post quantum signature is a compact JWS over the SAME payload as the classical one, with alg ML-DSA-65 and kid pq1 in
// the protected header (the JOSE registrations for ML-DSA are drafts, so the names may change). The keys are listed in keys.json
// with kty AKP and the public key in "pub".
// This file is bundled for browsers and for the npm package (scripts/sync.mjs, scripts/package.mjs) so those stay dependency free.
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128f } from '@noble/post-quantum/slh-dsa.js';

const enc = new TextEncoder();
const b64u = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = (s) => { const t = String(s).replace(/-/g, '+').replace(/_/g, '/'); return Uint8Array.from(atob(t + '='.repeat((4 - (t.length % 4)) % 4)), (c) => c.charCodeAt(0)); };

export const ALG_ML = 'ML-DSA-65';
export const ALG_SLH = 'SLH-DSA-SHA2-128f';
const ALGS = { [ALG_ML]: ml_dsa65, [ALG_SLH]: slh_dsa_sha2_128f };

// An ML-DSA-65 secret key is 4032 bytes, which is over the 5.1 kB Cloudflare allows for a secret once encoded. So the secret we keep is
// the 32 byte seed it grows from (43 characters); the full key is rebuilt from it, once per isolate. A full key still works.
const mlKeys = new Map();
function secretFor(alg, secretB64u) {
  if (alg !== ALG_ML) return unb64u(secretB64u);
  const raw = unb64u(secretB64u);
  if (raw.length !== 32) return raw;
  if (!mlKeys.has(secretB64u)) mlKeys.set(secretB64u, ml_dsa65.keygen(raw).secretKey);
  return mlKeys.get(secretB64u);
}

export function generate(alg) {
  const a = ALGS[alg]; if (!a) throw new Error('Unknown algorithm.');
  if (alg === ALG_ML) {
    const seed = crypto.getRandomValues(new Uint8Array(32));
    return { alg, pub: b64u(ml_dsa65.keygen(seed).publicKey), secret: b64u(seed) };
  }
  const { publicKey, secretKey } = a.keygen();
  return { alg, pub: b64u(publicKey), secret: b64u(secretKey) };
}
export const publicJwk = (alg, pubB64u) => ({ kty: 'AKP', alg, pub: pubB64u });

export function signBytes(alg, secretB64u, bytes) { return b64u(ALGS[alg].sign(bytes, secretFor(alg, secretB64u))); }
export function verifyBytes(alg, pubB64u, bytes, sigB64u) {
  try { return ALGS[alg].verify(unb64u(sigB64u), bytes, unb64u(pubB64u)); } catch { return false; }
}

// ---- seals: a second compact JWS over the same payload ----
// classicalJws: the Ed25519 compact JWS. Returns the post quantum compact JWS.
export function signSealPq(classicalJws, secretB64u, kid) {
  const [, payload] = classicalJws.split('.');
  const header = b64u(enc.encode(JSON.stringify({ alg: ALG_ML, kid, typ: 'application/seal+jws' })));
  const sig = signBytes(ALG_ML, secretB64u, enc.encode(header + '.' + payload));
  return `${header}.${payload}.${sig}`;
}

// -> { state: 'valid' | 'absent' | 'invalid' | 'unknown-key', kid }. keys: the published keys document's list.
export function assessSealPq(classicalJws, pq, keys) {
  if (!pq) return { state: 'absent' };
  try {
    const [h, p, s] = String(pq).split('.');
    const header = JSON.parse(new TextDecoder().decode(unb64u(h)));
    if (header.alg !== ALG_ML) return { state: 'invalid', kid: header.kid };
    // it must be about the same payload as the classical signature
    if (p !== classicalJws.split('.')[1]) return { state: 'invalid', kid: header.kid };
    const key = (keys || []).find((k) => k.kid === header.kid && k.jwk && k.jwk.alg === ALG_ML);
    if (!key) return { state: 'unknown-key', kid: header.kid };
    if (key.notAfter) { const t = JSON.parse(new TextDecoder().decode(unb64u(p))).iat; if (typeof t === 'number' && t * 1000 > Date.parse(key.notAfter)) return { state: 'invalid', kid: header.kid }; }
    return { state: verifyBytes(ALG_ML, key.jwk.pub, enc.encode(h + '.' + p), s) ? 'valid' : 'invalid', kid: header.kid };
  } catch { return { state: 'invalid' }; }
}

// ---- log checkpoints: extra signature lines on the signed note (the Ed25519 line is untouched, so other tools ignore these) ----
// Signer names: <log name>+mldsa65 and <log name>+slhdsa128f. The 4 byte key hash is SHA 256 of name, newline, an algorithm byte
// (0xF1 ML-DSA-65, 0xF2 SLH-DSA-SHA2-128f; experimental, not a C2SP assignment) and the raw public key.
export const NOTE_ALG = { [ALG_ML]: { byte: 0xf1, suffix: '+mldsa65' }, [ALG_SLH]: { byte: 0xf2, suffix: '+slhdsa128f' } };
async function keyHash(name, alg, pub) {
  const d = new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array([...enc.encode(name + '\n'), NOTE_ALG[alg].byte, ...pub])));
  return d.slice(0, 4);
}
const std = (bytes) => btoa(String.fromCharCode(...bytes));
export async function pqNoteLine(alg, logName, secretB64u, pubB64u, body) {
  const name = logName + NOTE_ALG[alg].suffix;
  const sig = ALGS[alg].sign(enc.encode(body), secretFor(alg, secretB64u));
  const blob = new Uint8Array([...(await keyHash(name, alg, unb64u(pubB64u))), ...sig]);
  return `— ${name} ${std(blob)}\n`;
}
// note: the full note text. -> [{ alg, name }] for each post quantum line that verifies against a published key
export async function verifyPqNote(note, logName, pqKeys) {
  const at = note.lastIndexOf('\n\n'); if (at < 0) return [];
  const body = note.slice(0, at + 1), lines = note.slice(at + 2).split('\n').filter(Boolean);
  const ok = [];
  for (const k of pqKeys) {
    const alg = k.jwk.alg, name = logName + NOTE_ALG[alg].suffix, pub = unb64u(k.jwk.pub);
    for (const line of lines) {
      const m = /^— (\S+) (\S+)$/.exec(line); if (!m || m[1] !== name) continue;
      let raw; try { raw = Uint8Array.from(atob(m[2]), (c) => c.charCodeAt(0)); } catch { continue; }
      const want = await keyHash(name, alg, pub);
      if (raw.length < 5 || !want.every((b, i) => b === raw[i])) continue;
      if (ALGS[alg].verify(raw.slice(4), enc.encode(body), pub)) { ok.push({ alg, name, kid: k.kid }); break; }
    }
  }
  return ok;
}
