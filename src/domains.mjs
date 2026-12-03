// Proving you control a domain, so a seal can show "verified: example.com" next to the sealer.
// Add the domain, publish the TXT record shown, then ask us to check it (a DNS over HTTPS lookup).
import { json, readJson, sameSiteJson } from './http.mjs';
import { init } from './db.mjs';
import { userFrom } from './accounts.mjs';

const DOMAIN_RE = /^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/;
const MAX = 5;
export const txtName = (d) => `_extrafemi-seal.${d}`;
export const txtValue = (t) => `extrafemi-seal-verify=${t}`;

async function txtRecords(name) {
  const r = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=TXT`, { headers: { Accept: 'application/dns-json' } });
  if (!r.ok) throw new Error('dns');
  const d = await r.json();
  return (d.Answer || []).filter((a) => a.type === 16).map((a) => String(a.data).replace(/^"|"$/g, '').replace(/" "/g, ''));
}

export async function handleDomains(request, env, path) {
  const user = await userFrom(request, env);
  if (!user) return json(401, { error: 'Not signed in.' });
  await init(env.DB);
  if (request.method === 'GET') {
    const rows = (await env.DB.prepare('SELECT domain, token, verified FROM domains WHERE acct = ?1 ORDER BY domain').bind(user.id).all()).results || [];
    return json(200, { domains: rows.map((r) => ({ domain: r.domain, verified: r.verified, name: txtName(r.domain), value: r.verified ? null : txtValue(r.token) })) });
  }
  if (request.method !== 'POST') return json(405, { error: 'Method not allowed.' });
  if (!sameSiteJson(request)) return json(403, { error: 'Not allowed.' });
  const body = await readJson(request);
  const domain = String((body && body.domain) || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '');
  if (!DOMAIN_RE.test(domain)) return json(400, { error: 'Enter a domain such as example.com.' });

  if (path === '/v1/domains/add') {
    const n = (await env.DB.prepare('SELECT COUNT(*) AS n FROM domains WHERE acct = ?1').bind(user.id).first()).n;
    if (n >= MAX) return json(409, { error: `You can verify ${MAX} domains.` });
    const token = [...crypto.getRandomValues(new Uint8Array(12))].map((b) => b.toString(16).padStart(2, '0')).join('');
    await env.DB.prepare('INSERT OR IGNORE INTO domains (acct, domain, token) VALUES (?1, ?2, ?3)').bind(user.id, domain, token).run();
    const row = await env.DB.prepare('SELECT token, verified FROM domains WHERE acct = ?1 AND domain = ?2').bind(user.id, domain).first();
    return json(200, { domain, name: txtName(domain), value: row.verified ? null : txtValue(row.token), verified: row.verified });
  }
  const row = await env.DB.prepare('SELECT token, verified FROM domains WHERE acct = ?1 AND domain = ?2').bind(user.id, domain).first();
  if (!row) return json(404, { error: 'Add that domain first.' });
  if (path === '/v1/domains/remove') { await env.DB.prepare('DELETE FROM domains WHERE acct = ?1 AND domain = ?2').bind(user.id, domain).run(); return json(200, { ok: true }); }
  if (path === '/v1/domains/check') {
    if (row.verified) return json(200, { verified: row.verified });
    let found;
    try { found = await txtRecords(txtName(domain)); } catch { return json(502, { error: 'We could not look up your DNS just now. Try again in a minute.' }); }
    if (!found.includes(txtValue(row.token))) return json(200, { verified: null, message: 'We did not find the record yet. DNS can take a few minutes to update.' });
    const when = new Date().toISOString();
    await env.DB.prepare('UPDATE domains SET verified = ?3 WHERE acct = ?1 AND domain = ?2').bind(user.id, domain, when).run();
    return json(200, { verified: when });
  }
  return json(404, { error: 'Not found.' });
}
