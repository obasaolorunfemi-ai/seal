// The public log, newest first: for every line only its number in the list, the time, and the long number made from the file.
import { groups, longNumber } from './longnum.js';
import { sha256Hex, readFileSeal } from './seal.js';

const PAGE = 25;
const rows = document.getElementById('log-rows'), more = document.getElementById('log-more'), count = document.getElementById('log-count');
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; };
const claims = (jws) => JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(jws.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0))));
const when = (t) => new Date(t).toLocaleString(undefined, { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' });

function line(index, t, h) {
  const li = el('li'), top = el('p', 'linetop'), num = el('p', 'longnum small');
  top.append(el('b', null, 'Line ' + (index + 1)), el('span', null, when(t)));
  groups(num, h);
  li.append(top, num);
  return li;
}

let next = null; // one past the newest line not yet shown
async function read(start, limit) {
  const r = await fetch(`/log/leaves?start=${start}&limit=${limit}`, { cache: 'no-store' });
  if (!r.ok) throw new Error('not read');
  return r.json();
}
async function show() {
  more.disabled = true;
  try {
    if (next === null) next = (await read(0, 1)).size;
    const start = Math.max(0, next - PAGE);
    const d = next > 0 ? await read(start, next - start) : { leaves: [] };
    for (const leaf of d.leaves.slice().reverse()) { const c = claims(leaf.jws); rows.append(line(leaf.index, c.t, c.h)); }
    next = start;
    count.textContent = d.size === undefined ? 'No seals yet.' : `${d.size.toLocaleString()} lines so far.`;
    more.hidden = next === 0;
  } catch {
    count.textContent = 'The log could not be read just now. Try again in a moment.';
    more.hidden = false;
  }
  more.disabled = false;
}
more.addEventListener('click', show);

// searching: the results take the place of the list until it is asked for again
const $ = (id) => document.getElementById(id);
const whole = (on) => { $('log-results').hidden = on; rows.hidden = !on; more.hidden = !on || next === 0; };
let turn = 0;
async function search(q, none) {
  const mine = ++turn;
  whole(false); $('log-found').replaceChildren(); $('log-answer').textContent = 'Searching.';
  let text = 'The log could not be searched just now. Try again in a moment.', found = [];
  try {
    const r = await fetch('/v1/log/search?q=' + encodeURIComponent(q), { cache: 'no-store' });
    const d = await r.json();
    if (r.ok) { found = d.matches; text = found.length ? `${found.length} ${found.length === 1 ? 'line' : 'lines'} found.` : none; }
    else if (d.error) text = d.error;
  } catch { /* said above */ }
  if (mine !== turn) return;
  $('log-answer').textContent = text;
  $('log-found').replaceChildren(...found.map((m) => line(m.index, m.t, m.h)));
}
$('log-find').addEventListener('submit', (e) => {
  e.preventDefault();
  const q = $('log-q').value.trim();
  if (q) search(q, 'Nothing in the log matches that.'); else whole(true);
});
$('log-file').addEventListener('change', async (e) => {
  const file = e.target.files[0];
  if (!file) return;
  const bytes = new Uint8Array(await file.arrayBuffer()), sealed = readFileSeal(bytes);
  // a sealed copy carries its seal after the original bytes, and the log lists the original
  const h = await sha256Hex(sealed && sealed.len ? bytes.subarray(0, sealed.len) : bytes);
  e.target.value = ''; $('log-q').value = h;
  search(h, 'That exact file is not in the log. A resized photo will not be found here: try Check a file.');
});
$('log-all').addEventListener('click', () => { turn++; $('log-q').value = ''; whole(true); });
longNumber(document.getElementById('log-root'));
show();
