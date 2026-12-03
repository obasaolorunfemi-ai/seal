// Which key signs what. Seal keys sign seals, credentials and revocation lists. A separate log key signs transparency
// log checkpoints, so a problem with one does not touch the other. If no log key is configured, the log falls back to
// the active seal key (and /log/key says so), so a half finished rotation never produces a checkpoint nobody can verify.
import KEYS from '../keys.json';
import { unb64u } from '../lib/seal.js';
import { signSealPq } from '../lib/pq.js';

const purposeOf = (k) => k.purpose || 'seal';
export const sealKeys = () => KEYS.keys.filter((k) => purposeOf(k) === 'seal');
export const logKeys = () => KEYS.keys.filter((k) => purposeOf(k) === 'log');

export const activeSealKid = (env) => env.ACTIVE_KID || sealKeys()[sealKeys().length - 1].kid;

// { kid, pub (raw 32 bytes), privateKey (a CryptoKey), purpose } for checkpoints
export async function logSigner(env) {
  const log = logKeys()[logKeys().length - 1];
  if (log && env.LOG_PRIVATE_KEY) return { kid: log.kid, purpose: 'log', pub: unb64u(log.jwk.x), privateKey: await crypto.subtle.importKey('pkcs8', unb64u(env.LOG_PRIVATE_KEY), { name: 'Ed25519' }, false, ['sign']) };
  const sk = KEYS.keys.find((k) => k.kid === activeSealKid(env));
  return { kid: sk.kid, purpose: 'seal', pub: unb64u(sk.jwk.x), privateKey: await crypto.subtle.importKey('pkcs8', unb64u(env.SEAL_PRIVATE_KEY), { name: 'Ed25519' }, false, ['sign']) };
}

// Post quantum keys (see lib/pq.js). Signing is opt in: PQ_SIGN=1 and the PQ_PRIVATE_KEY secret turn it on for seals and daily
// checkpoints; SLH_SIGN=1 and SLH_PRIVATE_KEY add the slow hash based backup signature to the daily checkpoint.
const byPurpose = (p) => KEYS.keys.filter((k) => k.purpose === p);
export const pqSealSigner = (env) => { const k = byPurpose('seal-pq').pop(); return k && env.PQ_SIGN === '1' && env.PQ_PRIVATE_KEY ? { kid: k.kid, secret: env.PQ_PRIVATE_KEY, pub: k.jwk.pub } : null; };
export const slhSigner = (env) => { const k = byPurpose('log-pq-backup').pop(); return k && env.SLH_SIGN === '1' && env.SLH_PRIVATE_KEY ? { kid: k.kid, secret: env.SLH_PRIVATE_KEY, pub: k.jwk.pub } : null; };
// The post quantum co-signature over a seal's payload (empty when signing is off).
export const pqFor = (env, jws) => { const k = pqSealSigner(env); return k ? signSealPq(jws, k.secret, k.kid) : ''; };
