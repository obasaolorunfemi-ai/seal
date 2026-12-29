const $ = (id) => document.getElementById(id);
// Each part has its own pill in the page; this fills in what the service says about it.
const set = (part, ok, detail) => {
  const li = document.querySelector(`[data-part="${part}"]`);
  if (!li) return;
  li.className = 'pill ' + (ok === null ? 'f-stone' : ok ? 'f-paper' : 'f-pink');
  li.querySelector('output').textContent = ok === null ? 'Unknown' : ok ? 'Working' : 'Problem';
  li.querySelector('.detail').textContent = detail;
};
const parts = [...document.querySelectorAll('[data-part]')].map((li) => li.dataset.part);

try {
  const r = await fetch('/v1/status', { cache: 'no-store' });
  const d = await r.json();
  const c = d.checks || {};
  $('head').textContent = d.ok ? 'All systems working.' : 'Not everything is working.';
  $('lede').textContent = d.ok ? 'Sealing and checking are both available.' : 'Something needs attention. We have been told, but you can also report it to us.';
  const log = c.log, a = c.anchors;
  const day = (d) => new Date(d + 'T12:00:00').toLocaleDateString(undefined, { dateStyle: 'medium' });
  set('Database', !!(c.database && c.database.ok), c.database && c.database.ok ? 'Answering.' : 'Not answering.');
  set('Signing', !!(c.signing && c.signing.ok), c.signing && c.signing.ok ? 'Ready.' : 'Not ready.');
  set('Sign in email', !!(c.mail && c.mail.ok), c.mail && c.mail.ok ? 'Set up.' : 'Not set up.');
  if (log) set('Transparency log', !!log.ok, `${log.size} seals listed. ${log.lastCheckpointDay ? 'Last daily copy ' + day(log.lastCheckpointDay) + '.' : 'No daily copy yet.'}`);
  else set('Transparency log', null, 'No answer.');
  if (a) set('Daily anchors', !!a.ok, `Confirmed by ${a.timestamps} outside services. ${a.opentimestamps === 'bitcoin' ? 'Also recorded on Bitcoin.' : a.opentimestamps === 'pending' ? 'The Bitcoin record is on its way.' : ''}`);
  else set('Daily anchors', null, 'No answer.');
  $('when').textContent = 'Checked ' + new Date(d.time).toLocaleString() + '.';
} catch {
  $('head').textContent = 'Cannot reach the service.';
  $('lede').textContent = 'The status check itself failed. Your own connection may be the cause.';
  parts.forEach((p) => set(p, null, 'No answer.'));
}
