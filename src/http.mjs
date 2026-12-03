// Small helpers shared by the Worker's route files.
export const JSON_H = { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' };
export const CORS = { 'Access-Control-Allow-Origin': '*' };
export const json = (status, body, extra) => new Response(JSON.stringify(body), { status, headers: { ...JSON_H, ...(extra || {}) } });

export async function readJson(request) {
  if (!/^application\/json/i.test(request.headers.get('content-type') || '')) return null;
  try { const b = await request.json(); return b && typeof b === 'object' ? b : null; } catch { return null; }
}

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
