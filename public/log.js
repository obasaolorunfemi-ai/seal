// The public log, laid out like a ledger explorer: a search, the daily checks, how busy it has been and the latest seals.
// A line shows only its number, its time and the long number made from the file. Opening one shows the checking page.
import { giveFile } from './handoff.js';
import { el, claims, date, ago, get, leaves, row } from './rows.js';

const $ = (id) => document.getElementById(id);

// ---------- latest seals ----------
const PAGE = 8;
let next = null; // one past the newest line not yet shown
async function older() {
  const more = $('log-more'), state = $('log-state');
  more.disabled = true;
  try {
    if (next === null) next = (await leaves(0, 1)).size;
    const start = Math.max(0, next - PAGE);
    const list = next > 0 ? (await leaves(start, next - start)).leaves : [];
    for (const leaf of list.slice().reverse()) { const c = claims(leaf.jws); $('log-rows').appendChild(row(leaf.index, c.t, c.h)); }
    next = start;
    state.textContent = 'No seals yet.'; state.hidden = !!$('log-rows').children.length;
    more.hidden = next === 0;
  } catch {
    state.textContent = 'The log could not be read just now. Try again in a moment.'; state.hidden = false;
    more.hidden = false;
  }
  more.disabled = false;
}
$('log-more').addEventListener('click', older);

// ---------- the daily checks: one square for each of the last fourteen days ----------
const short = (day) => new Date(day + 'T00:00:00Z').toLocaleDateString(undefined, { day: 'numeric', month: 'short', timeZone: 'UTC' });
const confirmed = (d) => `dated by ${d.timestamps.length} outside ${d.timestamps.length === 1 ? 'service' : 'services'}`;
async function checks() {
  const last = $('day-last');
  let days;
  try { days = (await get('/log/daily')).days; } catch { last.textContent = 'The daily checks could not be read just now.'; return; }
  const by = new Map(days.map((d) => [d.day, d]));
  const two = Array.from({ length: 14 }, (_, i) => new Date(Date.now() - (13 - i) * 864e5).toISOString().slice(0, 10));
  $('day-strip').replaceChildren(...two.map((day) => {
    const d = by.get(day), done = !!(d && d.timestamps.length);
    const li = el('li', done ? 'done' : ''), text = `${short(day)}: ${done ? confirmed(d) : 'no check'}`;
    li.title = text; li.appendChild(el('span', 'sr', text));
    return li;
  }));
  $('s-a').textContent = short(two[0]); $('s-b').textContent = short(two[13]);
  const newest = days.find((d) => d.timestamps.length);
  if (!newest) { last.textContent = days.length ? 'The newest copy is waiting for its date.' : 'The first daily check has not happened yet.'; return; }
  const coin = newest.opentimestamps && newest.opentimestamps.status;
  last.textContent = `Latest: ${date(newest.day + 'T00:00:00Z', { timeZone: 'UTC' })}, ${confirmed(newest)}.` + (coin === 'bitcoin' ? ' Also recorded on Bitcoin.' : coin ? ' The Bitcoin record is on its way.' : '');
}

// ---------- the fourteen day line ----------
async function chart() {
  const svg = $('chart');
  let list;
  try { list = (await get('/v1/log/activity')).days; } catch { return; }
  const top = Math.max(1, ...list.map((d) => d.n));
  const pts = list.map((d, i) => [i * 10, 56 - (d.n / top) * 52]);
  // a gentle curve through the days, flat at each point so it never dips below zero
  const line = pts.map(([x, y], i) => (i ? `C${pts[i - 1][0] + 5} ${pts[i - 1][1]} ${x - 5} ${y} ${x} ${y}` : `M${x} ${y}`)).join(' ');
  const draw = (tag, attrs) => { const e = document.createElementNS('http://www.w3.org/2000/svg', tag); for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v); return e; };
  svg.replaceChildren(draw('path', { d: line + ' L130 56 L0 56 Z', class: 'xfill' }), draw('path', { d: line, class: 'xline' }));
  list.forEach((d, i) => {
    const hit = draw('rect', { x: i * 10 - 5, y: 0, width: 10, height: 60, class: 'xhit' }), tip = draw('title', {});
    tip.textContent = `${date(d.day + 'T00:00:00Z', { timeZone: 'UTC' })}: ${d.n} ${d.n === 1 ? 'seal' : 'seals'}`;
    hit.appendChild(tip); svg.appendChild(hit);
  });
  $('y-top').textContent = top.toLocaleString();
  const label = (d) => new Date(d.day + 'T00:00:00Z').toLocaleDateString(undefined, { day: 'numeric', month: 'short', timeZone: 'UTC' });
  $('x-a').textContent = label(list[0]); $('x-b').textContent = label(list[7]); $('x-c').textContent = label(list[13]);
}

// ---------- searching: one match opens the checking page, several are listed ----------
let turn = 0, shownDay = null, oldest = -1;
const say = (text) => { const p = $('log-answer'); p.textContent = text; p.hidden = !text; };
const clear = () => { turn++; shownDay = null; $('log-results').hidden = true; $('log-found').replaceChildren(); $('log-found-more').hidden = true; $('rk').textContent = 'Search results'; say(''); };
const found = (list) => { for (const m of list) $('log-found').appendChild(row(m.index, m.t, m.h)); if (list.length) { oldest = list[list.length - 1].index; $('log-results').hidden = false; } };
async function ask(params) {
  try {
    const r = await fetch('/v1/log/search?' + new URLSearchParams(params), { cache: 'no-store' });
    const d = await r.json();
    return r.ok ? d : { error: d.error };
  } catch { return { error: null }; }
}
const failed = (d) => d.error || 'The log could not be searched just now. Try again in a moment.';

// a day, from midnight to midnight on the reader's own clock
function span(day) {
  const [y, m, d] = day.split('-').map(Number);
  return { from: new Date(y, m - 1, d).toISOString(), to: new Date(y, m - 1, d + 1).toISOString(), name: date(new Date(y, m - 1, d), { month: 'long' }) };
}
async function showDay(day) {
  clear();
  const { from, to, name } = span(day), mine = turn;
  say('Searching.');
  const d = await ask({ from, to });
  if (mine !== turn) return;
  if (!d.matches) return say(failed(d));
  shownDay = { from, to };
  say(d.matches.length ? '' : `Nothing was sealed on ${name}.`);
  $('rk').textContent = 'Sealed on ' + name;
  found(d.matches);
  $('log-found-more').hidden = !d.more;
}
$('log-day').addEventListener('change', (e) => { $('log-q').value = ''; if (e.target.value) showDay(e.target.value); else clear(); });
$('log-day').max = new Date().toLocaleDateString('en-CA');
$('log-found-more').addEventListener('click', async () => {
  const b = $('log-found-more'), mine = turn;
  b.disabled = true;
  const d = await ask({ ...shownDay, before: oldest });
  b.disabled = false;
  if (mine !== turn) return;
  if (!d.matches) return say(failed(d));
  found(d.matches);
  b.hidden = !d.more;
});

$('log-find').addEventListener('submit', async (e) => {
  e.preventDefault();
  const q = $('log-q').value.trim();
  $('log-day').value = '';
  // a date typed as 2026-12-29 is a day, not a number
  if (/^\d{4}-\d\d-\d\d$/.test(q)) return showDay(q);
  clear();
  if (!q) return;
  const mine = turn;
  say('Searching.');
  const d = await ask({ q });
  if (mine !== turn) return;
  if (!d.matches) return say(failed(d));
  if (d.matches.length === 1) { say(''); location.assign('/verify?h=' + d.matches[0].h); return; }
  say(d.matches.length ? `${d.matches.length} lines found. Choose one.` : 'Nothing in the log matches that.');
  found(d.matches);
});
$('log-all').addEventListener('click', () => { $('log-q').value = ''; $('log-day').value = ''; clear(); });
// a file is handed to the checking page, which does the full check there
$('log-file').addEventListener('change', async (e) => {
  const file = e.target.files[0];
  e.target.value = '';
  if (!file) return;
  clear();
  if (file.size > 100 * 1024 * 1024) return say('That file is over 100 MB.');
  try { await giveFile(file); } catch { return say('This browser could not pass the file on. Open Check a file and drop it there.'); }
  location.assign('/verify?from=log');
});
// coming back with the back button shows the page as it was, without the old "Searching."
addEventListener('pageshow', (e) => { if (e.persisted) say(''); });

older(); checks(); chart();
