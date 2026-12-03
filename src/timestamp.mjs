// POST /v1/timestamp { d: <64 hex SHA 256 digest> }  ->  { tsr: <base64 RFC 3161 response>, tsa, genTime }
// A relay to a public time stamping authority, so a browser (which cannot call one directly) or a product
// can add a PAdES document time stamp to a PDF. Needs a signed in account or a product key. The authority
// only ever sees a digest.
import { json, readJson, sameSiteJson, CORS } from './http.mjs';
import { init } from './db.mjs';
import { userFrom } from './accounts.mjs';
import { productFor, bumpUsage } from './seals.mjs';
import { buildRequest, readResponse } from '../lib/tsr.js';

const TSA = (env) => env.TSA_URL || 'http://timestamp.digicert.com';
const b64 = (u8) => { let s = ''; for (const b of u8) s += String.fromCharCode(b); return btoa(s); };

export async function timestamp(request, env) {
  await init(env.DB);
  const product = await productFor(request, env);
  const user = product ? null : await userFrom(request, env);
  if (!product && !user) return json(401, { error: 'Sign in to add a time stamp.' }, CORS);
  if (user && !sameSiteJson(request)) return json(403, { error: 'Not allowed.' });
  const body = await readJson(request);
  if (!body || !/^[a-f0-9]{64}$/.test(body.d || '')) return json(400, { error: 'Send { d } with a 64 character SHA 256 digest.' });
  const limit = product ? 5000 : Number(env.USER_TIMESTAMP_LIMIT) > 0 ? Number(env.USER_TIMESTAMP_LIMIT) : 20;
  if (await bumpUsage(env, 'ts:' + (product || user.id), limit)) return json(429, { error: 'Daily time stamp limit reached.' });
  const digest = Uint8Array.from(body.d.match(/../g), (h) => parseInt(h, 16));
  try {
    const r = await fetch(TSA(env), { method: 'POST', headers: { 'Content-Type': 'application/timestamp-query' }, body: buildRequest(digest), signal: AbortSignal.timeout(10000) });
    if (!r.ok) return json(502, { error: 'The time stamping authority did not answer. Try again in a moment.' });
    const bytes = new Uint8Array(await r.arrayBuffer());
    const info = readResponse(bytes);
    if (!info.ok || info.digest !== body.d) return json(502, { error: 'The time stamping authority gave an unusable answer.' });
    return json(200, { tsr: b64(bytes), tsa: new URL(TSA(env)).host, genTime: info.genTime });
  } catch { return json(502, { error: 'The time stamping authority could not be reached.' }); }
}
