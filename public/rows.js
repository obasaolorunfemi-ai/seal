// One line of the public log as a row: its number, when it was sealed and a short form of the long number made from
// the file. Opening it shows the checking page. Used by the public log and the homepage.
export const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; };
export const claims = (jws) => JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(jws.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0))));
export const date = (t, more) => new Date(t).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric', ...more });
const exact = (t) => new Date(t).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' });
export function ago(t) {
  const s = Math.min(0, (Date.parse(t) - Date.now()) / 1000);
  if (s > -60) return 'Just now';
  for (const [unit, size, under] of [['minute', 60, 3600], ['hour', 3600, 86400], ['day', 86400, 86400 * 30]]) if (-s < under) return rtf.format(Math.round(s / size), unit);
  return date(t);
}
export const get = async (url) => { const r = await fetch(url, { cache: 'no-store' }); if (!r.ok) throw new Error('not read'); return r.json(); };
export const leaves = (start, limit) => get(`/log/leaves?start=${start}&limit=${limit}`);
export function icon(name) { const box = el('span', 'xicon'); const i = el('px-icon'); i.setAttribute('name', name); box.appendChild(i); return box; }
export function row(index, t, h) {
  const li = el('li'), a = el('a', 'xrow'), who = el('span', 'xwho'), when = el('span', null, ago(t));
  a.href = '/verify?h=' + h; when.title = exact(t);
  who.append(el('b', null, 'Line ' + (index + 1)), when);
  a.append(icon('file'), who, el('span', 'xnum', `${h.slice(0, 8)} … ${h.slice(-8)}`)); li.appendChild(a);
  return li;
}
