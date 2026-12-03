// Small helpers shared by the Worker's route files.
export const JSON_H = { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' };
export const CORS = { 'Access-Control-Allow-Origin': '*' };
export const json = (status, body, extra) => new Response(JSON.stringify(body), { status, headers: { ...JSON_H, ...(extra || {}) } });

export const MAX_JSON = 65536;
export async function readJson(request, max = MAX_JSON) {
  if (!/^application\/json/i.test(request.headers.get('content-type') || '')) return null;
  if (Number(request.headers.get('content-length') || 0) > max) return null;
  try {
    const t = await request.text();
    if (t.length > max) return null;
    const b = JSON.parse(t);
    return b && typeof b === 'object' && !Array.isArray(b) ? b : null;
  } catch { return null; }
}

// Security relevant events, one JSON line each, for Cloudflare's logs. Never put an email, a code or a key in `data`.
export function logEvent(event, data) { try { console.log(JSON.stringify({ evt: event, ...(data || {}) })); } catch { /* never fail a request over a log line */ } }

// A state changing call from a browser must come from this site: a JSON body (a plain cross site
// form cannot send one) and an Origin that matches the host. SameSite=Lax on the cookie is the second layer.
export function sameSiteJson(request) {
  if (!/^application\/json/i.test(request.headers.get('content-type') || '')) return false;
  const origin = request.headers.get('origin');
  if (!origin) return false;
  try { return new URL(origin).host === new URL(request.url).host; } catch { return false; }
}

export const clientIp = (request) => request.headers.get('cf-connecting-ip') || 'unknown';
export const cleanText = (s, n) => String(s == null ? '' : s).replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, n);
