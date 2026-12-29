// Finding a sealed picture again after a chat or social app has resized it. The browser sends a short code of what the picture looks like
// (public/look.js), never the picture. It is a hint for the reader, not part of the seal: the code is whatever the sealer's browser said, and
// it cannot show that small details are unchanged. So it is kept beside the seals, outside the signed record and the public log.
import { json, readJson } from './http.mjs';
import { init } from './db.mjs';

const NEAR = 15; // of 256 marks. Sixteen bands mean any code within 15 marks shares at least one band exactly, so none is missed.
const bands = (h) => h.match(/.{4}/g);
export const cleanLook = (x) => (x && typeof x.h === 'string' && /^[a-f0-9]{64}$/.test(x.h) && Number.isFinite(x.r) && x.r > 0.05 && x.r < 20 ? { h: x.h, r: x.r } : null);

export async function saveLook(env, id, acct, look) {
  const r = await env.DB.prepare('INSERT OR IGNORE INTO looks (id, acct, look, r) VALUES (?1, ?2, ?3, ?4)').bind(id, acct, look.h, look.r).run();
  if (r.meta && r.meta.changes) await env.DB.batch(bands(look.h).map((val, i) => env.DB.prepare('INSERT INTO look_bands (band, val, id) VALUES (?1, ?2, ?3)').bind(i, val, id)));
}

const apart = (a, b) => { let n = 0; for (let i = 0; i < 64; i++) { let x = parseInt(a[i], 16) ^ parseInt(b[i], 16); while (x) { n += x & 1; x >>= 1; } } return n; };

// The ids of seals over pictures that look like this one and have the same shape.
export async function findAlike(env, look) {
  const parts = bands(look.h);
  const where = parts.map((_, i) => `(b.band = ${i} AND b.val = ?${i + 1})`).join(' OR ');
  const rows = (await env.DB.prepare(`SELECT DISTINCT l.id, l.look, l.r FROM look_bands b JOIN looks l ON l.id = b.id WHERE ${where} LIMIT 200`).bind(...parts).all()).results || [];
  return rows.filter((x) => Math.abs(x.r / look.r - 1) < 0.03 && apart(x.look, look.h) <= NEAR).map((x) => x.id);
}

// POST /v1/like {h, r}. Public, like the lookup by fingerprint. The oldest seals come first.
export async function alike(request, env, publicRecord) {
  const look = cleanLook(await readJson(request));
  if (!look) return json(400, { error: 'Send { h, r }: the 64 character picture code and width over height.' });
  await init(env.DB);
  const seals = [];
  for (const id of (await findAlike(env, look)).slice(0, 20)) {
    const row = await env.DB.prepare("SELECT * FROM seals WHERE p = 'user' AND id = ?1").bind(id).first();
    if (row) seals.push(await publicRecord(env, row));
  }
  seals.sort((a, b) => a.t.localeCompare(b.t));
  return json(200, { seals: seals.slice(0, 5) });
}
