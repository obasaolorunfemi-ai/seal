// Once a day, on the first sealing of the day (no scheduled job needed):
//   - keep only what is needed: old codes, rate counters, usage counts, webhook records, alerts and reports are deleted;
//   - seal the public keys document, so every change to the keys is a dated entry in the public log.
import KEYS from '../keys.json';
import { signSeal3 } from '../lib/seal.js';
import { issue } from './log.mjs';
import { activeSealKid, pqFor } from './keys.mjs';
import { logEvent } from './http.mjs';

const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');

// Exactly the bytes served at /.well-known/seal-keys.json, so anyone can hash what they download.
export const keysDocument = () => JSON.stringify(KEYS);
export const keysHash = async () => hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(keysDocument())));

export async function purge(env) {
  const now = Date.now(), day = 864e5;
  const iso = (ms) => new Date(now - ms).toISOString();
  await env.DB.batch([
    env.DB.prepare('DELETE FROM codes WHERE exp < ?1').bind(now - day),
    env.DB.prepare('DELETE FROM rate WHERE exp < ?1').bind(now),
    env.DB.prepare('DELETE FROM reserved WHERE exp < ?1').bind(now),
    env.DB.prepare('DELETE FROM wa_challenges WHERE exp < ?1').bind(now),
    env.DB.prepare('DELETE FROM usage WHERE day < ?1').bind(iso(8 * day).slice(0, 10)),
    env.DB.prepare('DELETE FROM webhook_deliveries WHERE t < ?1').bind(iso(30 * day)),
    env.DB.prepare('DELETE FROM alerts WHERE ts < ?1').bind(now - 60 * day),
    env.DB.prepare('DELETE FROM reports WHERE t < ?1').bind(iso(365 * day)),
  ]);
}

async function sealKeysDocument(env) {
  const h = await keysHash();
  const last = await env.DB.prepare("SELECT v FROM meta WHERE k = 'keys_h'").first();
  if (last && last.v === h) return;
  const id = 'KEYS-' + h.slice(0, 16), t = new Date().toISOString(), kid = activeSealKid(env);
  const jws = await signSeal3({ p: 'seal', id, h, t, kid, by: 'seal.extrafemi.com', k: 'file' }, env.SEAL_PRIVATE_KEY);
  const pq = pqFor(env, jws);
  await issue(env, jws, (i) => env.DB.prepare("INSERT OR IGNORE INTO seals (p, id, h, t, kid, sig, v, by, k, title, acct, jws, log_idx, pq) VALUES ('seal', ?1, ?2, ?3, ?4, '', 3, 'seal.extrafemi.com', 'file', 'Public keys document', '', ?5, ?6, ?7)").bind(id, h, t, kid, jws, i, pq));
  await env.DB.prepare("INSERT INTO meta (k, v) VALUES ('keys_h', ?1) ON CONFLICT(k) DO UPDATE SET v = ?1").bind(h).run();
  logEvent(last ? 'keys_changed' : 'keys_first_sealed', { id });
}

export async function dailyMaintenance(env) {
  try {
    if (!env.SEAL_PRIVATE_KEY) return;
    const today = new Date().toISOString().slice(0, 10);
    const rows = (await env.DB.prepare("SELECT k, v FROM meta WHERE k IN ('maint_day', 'keys_h')").all()).results || [];
    const meta = Object.fromEntries(rows.map((r) => [r.k, r.v]));
    const newDay = meta.maint_day !== today;
    // A changed keys document is sealed at the next seal, not the next day, so a deploy that rotates keys is logged at once.
    const keysChanged = meta.keys_h !== (await keysHash());
    if (!newDay && !keysChanged) return;
    if (newDay) {
      await env.DB.prepare("INSERT INTO meta (k, v) VALUES ('maint_day', ?1) ON CONFLICT(k) DO UPDATE SET v = ?1").bind(today).run();
      await purge(env);
    }
    await sealKeysDocument(env);
  } catch (e) { console.error('daily maintenance failed', e && e.message); }
}
