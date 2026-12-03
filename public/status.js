const $ = (id) => document.getElementById(id);
const row = (name, ok, detail) => {
  const tr = document.createElement('tr');
  const a = document.createElement('td'); a.textContent = name;
  const b = document.createElement('td'); const tag = document.createElement('span'); tag.className = 'tag ' + (ok ? 'good' : 'bad'); tag.textContent = ok ? 'Working' : 'Problem'; b.appendChild(tag);
  const c = document.createElement('td'); c.textContent = detail;
  tr.append(a, b, c); return tr;
};
try {
  const r = await fetch('/v1/status', { cache: 'no-store' });
  const d = await r.json();
  const c = d.checks || {};
  $('head').replaceChildren(document.createTextNode(d.ok ? 'All systems ' ), Object.assign(document.createElement('em'), { textContent: d.ok ? 'working.' : 'not all working.' }));
  $('lede').textContent = d.ok ? 'Sealing and checking are both available.' : 'Something needs attention. We have been told, but you can also report it from the security page.';
  const rows = $('rows');
  rows.append(
    row('Database', !!(c.database && c.database.ok), c.database && c.database.ms !== undefined ? `answered in ${c.database.ms} ms` : 'not answering'),
    row('Signing', !!(c.signing && c.signing.ok), c.signing && c.signing.activeSealKey ? `seal key ${c.signing.activeSealKey}, log key ${c.signing.logKey} (${c.signing.logKeyPurpose})` : 'keys missing'),
    row('Sign in email', !!(c.mail && c.mail.ok), c.mail && c.mail.ok ? 'configured' : 'not configured'));
  if (c.log) rows.append(row('Transparency log', !!c.log.ok, `${c.log.size} seals, latest checkpoint ${c.log.lastCheckpointDay || 'none yet'}`));
  if (c.anchors) rows.append(row('Daily anchors', !!c.anchors.ok, `${c.anchors.timestamps} time stamps, Bitcoin proof ${c.anchors.opentimestamps}, ${c.anchors.witnesses} witness cosignatures`));
  $('when').textContent = 'Checked ' + new Date(d.time).toLocaleString() + '.';
} catch {
  $('head').textContent = 'Cannot reach the service.';
  $('lede').textContent = 'The status check itself failed. Your own connection may be the cause.';
}
