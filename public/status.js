const $ = (id) => document.getElementById(id);
// Each part has its own pill in the page; this fills in what the service says about it.
const set = (part, ok, detail) => {
  const li = document.querySelector(`[data-part="${part}"]`);
  if (!li) return;
  li.className = 'pill ' + (ok === null ? 'f-stone' : ok ? 'f-blue' : 'f-pink');
  li.querySelector('output').textContent = ok === null ? 'Unknown' : ok ? 'Working' : 'Problem';
  li.querySelector('.detail').textContent = detail;
};
const parts = [...document.querySelectorAll('[data-part]')].map((li) => li.dataset.part);

try {
  const r = await fetch('/v1/status', { cache: 'no-store' });
  const d = await r.json();
  const c = d.checks || {};
  $('head').textContent = d.ok ? 'All systems working.' : 'Not everything is working.';
  $('lede').textContent = d.ok ? 'Sealing and checking are both available.' : 'Something needs attention. We have been told, but you can also report it from the security page.';
  set('Database', !!(c.database && c.database.ok), c.database && c.database.ms !== undefined ? `Answered in ${c.database.ms} ms.` : 'Not answering.');
  set('Signing', !!(c.signing && c.signing.ok), c.signing && c.signing.activeSealKey ? `Seal key ${c.signing.activeSealKey}, log key ${c.signing.logKey} (${c.signing.logKeyPurpose}).` : 'Keys missing.');
  set('Sign in email', !!(c.mail && c.mail.ok), c.mail && c.mail.ok ? 'Configured.' : 'Not configured.');
  if (c.log) set('Transparency log', !!c.log.ok, `${c.log.size} seals, latest checkpoint ${c.log.lastCheckpointDay || 'none yet'}.`);
  else set('Transparency log', null, 'No answer.');
  if (c.anchors) set('Daily anchors', !!c.anchors.ok, `${c.anchors.timestamps} time stamps, Bitcoin proof ${c.anchors.opentimestamps}, ${c.anchors.witnesses} witness cosignatures.`);
  else set('Daily anchors', null, 'No answer.');
  $('when').textContent = 'Checked ' + new Date(d.time).toLocaleString() + '.';
} catch {
  $('head').textContent = 'Cannot reach the service.';
  $('lede').textContent = 'The status check itself failed. Your own connection may be the cause.';
  parts.forEach((p) => set(p, null, 'No answer.'));
}
