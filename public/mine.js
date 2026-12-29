// The signed in person's own seals, with every detail Seal keeps about each one.
import { groups } from './longnum.js';

const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; };
const day = (t) => new Date(t).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' });
const exact = (t) => new Date(t).toLocaleString(undefined, { dateStyle: 'full', timeStyle: 'medium' });
let seals = [], more = false;

function signedOut(text) {
  seals = []; $('me-rows').replaceChildren(); $('me-list').hidden = true; $('me-in').hidden = false;
  $('me-line').textContent = text || 'Sign in to see every file you have sealed.';
}
document.addEventListener('seal:signedout', () => signedOut('You are signed out.'));

function detail(x, row) {
  const box = el('div', 'xmorebox'), dl = el('dl');
  const add = (k, v) => { const pair = el('div', 'pair'), dd = el('dd'); dd.append(v); pair.append(el('dt', null, k), dd); dl.appendChild(pair); return dd; };
  add('Sealed on', exact(x.t));
  add('Status', x.revoked ? 'Withdrawn. It stays in the public log, marked as withdrawn.' : 'Valid');
  add('Seal number', x.id);
  add('Public log', x.line ? 'Line ' + x.line : 'Not listed');
  add('What was sealed', x.k === 'batch' ? `${x.n} files together` : 'One file');
  if (x.picture) add('If it is resized', 'The picture can still be recognised');
  const num = el('span', 'longnum small'); groups(num, x.h); add('Long number', num);
  const actions = el('div', 'actions'), page = '/v/' + encodeURIComponent(x.id);
  const link = (text, href) => { const a = el('a', 'btn ghost', text); a.href = href; actions.appendChild(a); };
  link('Open the seal page', page);
  if (x.k !== 'batch') link('Check a copy', '/verify?h=' + x.h);
  const copy = el('button', 'btn ghost', 'Copy the link'); copy.type = 'button';
  copy.onclick = () => navigator.clipboard.writeText(location.origin + page).then(() => { copy.textContent = 'Copied'; }, () => { copy.textContent = location.origin + page; });
  actions.appendChild(copy);
  if (!x.revoked) {
    const b = el('button', 'linkbtn', 'Withdraw this seal'); b.type = 'button'; let sure = false;
    b.onclick = async () => {
      if (!sure) { sure = true; b.textContent = 'Press again to withdraw. This cannot be undone.'; return; }
      b.disabled = true;
      try {
        const r = await fetch('/v1/revoke', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ id: x.id }) });
        if (r.status === 401) return signedOut('Please sign in again.');
        if (!r.ok) throw new Error();
        x.revoked = true; row.replaceWith(item(x, true));
      } catch { b.disabled = false; b.textContent = 'That did not work. Press to try again'; }
    };
    actions.appendChild(b);
  }
  box.append(dl, actions);
  return box;
}

function item(x, open) {
  const li = el('li'), d = el('details'), s = el('summary', 'xrow'), ic = el('span', 'xicon'), i = el('px-icon'), who = el('span', 'xwho'), right = el('span', 'xright');
  i.setAttribute('name', 'file'); ic.appendChild(i);
  who.append(el('b', null, x.title || 'Untitled'), el('span', null, 'Sealed ' + day(x.t)));
  right.append(el('span', 'tag ' + (x.revoked ? 'bad' : 'good'), x.revoked ? 'Withdrawn' : 'Valid'));
  s.append(ic, who, right); d.appendChild(s);
  // the details are built when the row is first opened
  const fill = () => { if (d.open && d.children.length === 1) d.appendChild(detail(x, li)); };
  d.addEventListener('toggle', fill);
  if (open) { d.open = true; fill(); }
  li.appendChild(d);
  return li;
}

function draw() {
  const q = $('me-q').value.trim().toLowerCase(), state = $('me-state').value;
  const hex = q.replace(/\s+/g, '');
  const list = seals.filter((x) => (!state || (state === 'withdrawn') === x.revoked)
    && (!q || (x.title || 'untitled').toLowerCase().includes(q) || x.id.toLowerCase().includes(q) || (hex.length >= 6 && x.h.startsWith(hex))));
  $('me-rows').replaceChildren(...list.map((x) => item(x)));
  const none = $('me-none'); none.hidden = !!list.length;
  none.textContent = !seals.length ? 'You have not sealed anything yet.' : more ? 'No match among the seals shown. Show older seals to look further.' : 'No seal of yours matches that.';
  $('me-more').hidden = !more;
}
$('me-q').addEventListener('input', draw);
$('me-state').addEventListener('change', draw);

async function load(before) {
  const r = await fetch('/v1/mine' + (before ? '?before=' + encodeURIComponent(before) : ''), { credentials: 'same-origin', cache: 'no-store' });
  if (r.status === 401) return signedOut();
  if (!r.ok) throw new Error('not read');
  const d = await r.json();
  seals = seals.concat(d.seals); more = d.more;
  $('me-line').textContent = `Signed in as ${d.email}. ${d.today} of ${d.limit} seals used today.`;
  $('me-in').hidden = true; $('me-list').hidden = false;
  draw();
}
const failed = () => { $('me-line').textContent = 'Your seals could not be read just now. Try again in a moment.'; };
$('me-more').addEventListener('click', async () => {
  const b = $('me-more'); b.disabled = true;
  try { await load(seals[seals.length - 1].t); } catch { b.textContent = 'That did not work. Press to try again'; }
  b.disabled = false;
});
load().catch(failed);
