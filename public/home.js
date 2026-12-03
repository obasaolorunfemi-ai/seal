// The home page: the statement that lights up as you scroll, and the live numbers from the service.
const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;

const statement = document.querySelector('[data-reveal]');
if (statement && !reduce) {
  const words = statement.textContent.trim().split(/\s+/);
  statement.replaceChildren();
  words.forEach((w, i) => {
    const s = document.createElement('span'); s.className = 'w'; s.textContent = w; statement.appendChild(s);
    if (i < words.length - 1) statement.appendChild(document.createTextNode(' '));
  });
  const spans = [...statement.querySelectorAll('.w')];
  let queued = false;
  const update = () => {
    queued = false;
    const r = statement.getBoundingClientRect(), vh = innerHeight;
    const p = Math.min(1, Math.max(0, (vh * 0.9 - r.top) / (vh * 0.45 + r.height * 0.6)));
    const n = Math.round(p * spans.length);
    spans.forEach((s, i) => s.classList.toggle('on', i < n));
  };
  const queue = () => { if (!queued) { queued = true; requestAnimationFrame(update); } };
  addEventListener('scroll', queue, { passive: true }); addEventListener('resize', queue); update();
}

const $ = (id) => document.getElementById(id);
(async () => {
  try {
    const d = await (await fetch('/v1/status', { cache: 'no-store' })).json();
    const c = d.checks || {};
    if (!c.log) throw new Error('no log');
    $('live-size').textContent = Number(c.log.size).toLocaleString();
    $('live-day').textContent = c.log.lastCheckpointDay ? new Date(c.log.lastCheckpointDay + 'T00:00:00Z').toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' }) : 'None yet';
    $('live-tsa').textContent = c.anchors ? String(c.anchors.timestamps) : 'None yet';
    $('live-btc').textContent = c.anchors ? ({ bitcoin: 'Confirmed', pending: 'Pending' }[c.anchors.opentimestamps] || 'None yet') : 'None yet';
    $('live-note').textContent = 'Read from the status page at ' + new Date(d.time).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' }) + '. A new Bitcoin anchor stays pending for a few hours before it is confirmed.';
  } catch {
    ['live-size', 'live-day', 'live-tsa', 'live-btc'].forEach((id) => { $(id).textContent = 'Not available'; });
    $('live-note').textContent = 'The live numbers could not be read just now. The status page shows the latest.';
  }
})();
