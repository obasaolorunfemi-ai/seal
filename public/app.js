// The Seal page: check any file, sign in, seal a file, manage your seals and domains.
// Everything a person types or a seal says goes in with textContent, never as HTML.
import { lookOf } from './look.js';
import { takeFile } from './handoff.js';
import { scan, sha256Hex, embedAny, addDocTimeStamp, sniff, makeSidecar, scanSidecar } from './seal.js';
import { stampPdf } from './stamp.js';

const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
// one pill: a dot with its pixel picture, what it is, and what it says
function pill(icon, fill, label, value, small) {
  const li = el('li', 'pill' + (fill ? ' ' + fill : ''));
  const dot = el('span', 'dot'); const px = el('px-icon'); px.setAttribute('name', icon); dot.appendChild(px);
  const what = el('span', 'what'); what.appendChild(el('b', null, label));
  if (small) what.appendChild(typeof small === 'string' ? el('small', null, small) : small);
  li.append(dot, what);
  if (value != null) li.appendChild(el('output', null, value));
  return li;
}
const MAX_BYTES = 100 * 1024 * 1024;
const NAMES = { fieldstone: 'Fieldstone', whetstone: 'Whetstone', inkstone: 'Inkstone', signsecure: 'SignSecure', touchstone: 'TouchStone', keystone: 'KeyStone for employers', wakafire: 'Wakafire Studio', seal: 'Seal' };
// A few of the checker's messages are written for programmers; these say the same in everyday words.
const PLAIN = [
  [/^The registry holds a different hash for this seal\.$/, 'Our records do not match this seal.'],
  [/The sealed content no longer matches its hash\./, 'The sealed content no longer matches.'],
  [/^The post quantum signature does not match\./, 'The extra security mark does not match.'],
  [/^This seal is signed only with an algorithm that may now be breakable, and there is no proof it was logged before [0-9-]+\./, 'This seal uses an old kind of security mark that may no longer be safe.'],
  [/^This seal was made with a key we do not recognise\.$/, 'We do not recognise who issued this seal.'],
  [/^This seal says it was made after its signing key was withdrawn\.$/, 'This seal claims a date it could not have been made on.'],
];
const plain = (m) => PLAIN.reduce((t, [from, to]) => t.replace(from, to), m || '');
const TITLES = { alike: 'Looks like a sealed picture', genuine: 'Unchanged since sealed', registered: 'Sealed', altered: 'Altered or forged', added: 'Added to since sealed', revoked: 'Withdrawn', 'unknown-key': 'Unknown seal', 'classical-only': 'Not trusted after the break', 'no-seal': 'No seal found', unreadable: 'Could not read it' };
const fmtTime = (t) => new Date(t).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });

let keys = [], policy;
const keysReady = fetch('/.well-known/seal-keys.json').then((r) => r.json()).then((d) => { keys = d.keys || []; policy = d.policy; }).catch(() => {});

async function api(path, body, method, retried) {
  const init = { method: method || (body ? 'POST' : 'GET'), credentials: 'same-origin', headers: { Accept: 'application/json' } };
  if (body) { init.headers['Content-Type'] = 'application/json'; init.body = JSON.stringify(body); }
  const r = await fetch(path, init);
  const d = await r.json().catch(() => ({}));
  if (!r.ok) {
    // The account has a passkey and this sign in used an emailed code: ask for the passkey, then do the thing again.
    if (d.passkey && !retried && hasPk) { await passkeyLogin(); return api(path, body, method, true); }
    const e = new Error(d.error || 'Something went wrong. Try again.'); e.status = r.status; e.reauth = !!d.reauth; e.passkey = !!d.passkey;
    if (e.reauth) { fetch('/v1/auth/logout', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: '{}' }).finally(() => { me = null; refresh(); }); }
    throw e;
  }
  return d;
}
const lookup = async (p, id) => { const r = await fetch(`/v1/lookup?p=${encodeURIComponent(p)}&id=${encodeURIComponent(id)}`); return r.ok ? r.json() : null; };

async function readFile(file) {
  if (file.size > MAX_BYTES) throw new Error('That file is over 100 MB.');
  const bytes = new Uint8Array(await file.arrayBuffer());
  return { bytes, h: await sha256Hex(bytes) };
}

function download(bytes, name, type) {
  const url = URL.createObjectURL(new Blob([bytes], { type }));
  const a = el('a'); a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 4000);
}

// ---------- passkeys ----------
const hasPk = !!(window.PublicKeyCredential && navigator.credentials && navigator.credentials.create);
const toBuf = (s) => { const t = s.replace(/-/g, '+').replace(/_/g, '/'); return Uint8Array.from(atob(t + '='.repeat((4 - (t.length % 4)) % 4)), (c) => c.charCodeAt(0)).buffer; };
const fromBuf = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
async function passkeyLogin() {
  const o = await api('/v1/passkey/login/options', {});
  let cred;
  try { cred = await navigator.credentials.get({ publicKey: { challenge: toBuf(o.challenge), rpId: o.rpId, userVerification: o.userVerification, timeout: o.timeout } }); }
  catch (e) { throw new Error(e && e.name === 'NotAllowedError' ? 'The passkey was not used. Try again, or use an emailed code.' : 'Your device could not use a passkey. Use an emailed code instead.'); }
  const r = cred.response;
  const d = await api('/v1/passkey/login/verify', { id: cred.id, response: { clientDataJSON: fromBuf(r.clientDataJSON), authenticatorData: fromBuf(r.authenticatorData), signature: fromBuf(r.signature), userHandle: r.userHandle ? fromBuf(r.userHandle) : '' } });
  me = d.email; await readMe();
  return d.email;
}
async function passkeyAdd(label) {
  const o = await api('/v1/passkey/register/options', {});
  let cred;
  try {
    cred = await navigator.credentials.create({ publicKey: { challenge: toBuf(o.challenge), rp: o.rp, user: { id: toBuf(o.user.id), name: o.user.name, displayName: o.user.displayName }, pubKeyCredParams: o.pubKeyCredParams, authenticatorSelection: o.authenticatorSelection, attestation: 'none', timeout: o.timeout, excludeCredentials: o.excludeCredentials.map((c) => ({ type: 'public-key', id: toBuf(c.id) })) } });
  } catch (e) { throw new Error(e && e.name === 'NotAllowedError' ? 'No passkey was made. Try again.' : e && e.name === 'InvalidStateError' ? 'This device already has a passkey for Seal.' : 'Your device could not make a passkey.'); }
  const r = cred.response;
  await api('/v1/passkey/register/verify', { id: cred.id, label, response: { clientDataJSON: fromBuf(r.clientDataJSON), attestationObject: fromBuf(r.attestationObject) } });
}
let meInfo = { passkeys: 0, withPasskey: false };
async function readMe() { try { const d = await api('/v1/me'); me = d.email; meInfo = { passkeys: d.passkeys || 0, withPasskey: !!d.withPasskey }; } catch { /* keep what we had */ } }

// ---------- results ----------
function whoLine(rec) {
  const who = rec.p === 'user' ? rec.by : (NAMES[rec.p] || rec.p);
  return who + (rec.emailDomainVerified ? ' (web address proved)' : '');
}

function recordCard(rec) {
  const c = el('div', 'rec');
  const top = el('div'); top.append(el('code', null, whoLine(rec)), ' ');
  if (rec.revoked) top.appendChild(el('span', 'tag bad', 'Withdrawn'));
  c.appendChild(top);
  c.appendChild(el('span', null, 'Sealed ' + fmtTime(rec.t)));
  if (rec.domains && rec.domains.length) c.appendChild(el('span', null, 'Web addresses proved by the sealer: ' + rec.domains.join(', ')));
  if (rec.p === 'user') { const a = el('a', null, 'Seal ' + rec.id); a.href = '/v/' + encodeURIComponent(rec.id); c.appendChild(a); }
  return c;
}

// Who sealed it comes first, and what that does and does not mean. A seal shows a file is unchanged; it never shows it is safe or true.
function sealerBlock(seal, rec) {
  const b = el('div', 'who');
  b.appendChild(el('p', 'label', 'Sealed by'));
  b.appendChild(el('p', 'whoname', seal.p === 'user' ? seal.by : (NAMES[seal.p] || seal.p)));
  const tags = el('p', 'tags');
  if (seal.p !== 'user') tags.appendChild(el('span', 'tag good', 'Issued by Seal or a partner product'));
  else {
    if (rec && rec.emailDomainVerified) tags.appendChild(el('span', 'tag good', 'Web address proved'));
    else tags.appendChild(el('span', 'tag warn', 'Not verified'));
    if (rec && rec.sealerNew) tags.appendChild(el('span', 'tag bad', 'New account'));
    if (rec && rec.sealerSince) tags.appendChild(el('span', 'tag', 'Account since ' + rec.sealerSince));
  }
  b.appendChild(tags);
  b.appendChild(el('p', 'cap', seal.p === 'user' && !(rec && rec.emailDomainVerified)
    ? 'Anyone can sign up with any email address, so this only tells you which address sealed it. It does not tell you who the person is, and it does not show the file is safe or true.'
    : 'A seal shows the file is unchanged since it was sealed. It does not show the file is safe or true.'));
  return b;
}

function showResult(box, res, name) {
  if (onVerifyPage) return showVerdict(res, name);
  box.replaceChildren();
  const card = el('div', 'result');
  const v = el('div', 'verdict ' + (res.status === 'registered' ? 'genuine' : res.status));
  v.appendChild(el('h2', null, TITLES[res.status] || 'Result'));
  v.appendChild(el('p', null, plain(res.message)));
  card.appendChild(v);
  const rec = res.record || (res.seal && res.checks && res.checks.record);
  if (res.seal) card.appendChild(sealerBlock(res.seal, rec));
  if (res.seal) {
    const dl = el('dl');
    const add = (k, val) => { const pair = el('div', 'pair'); pair.append(el('dt', null, k), el('dd', null, val)); dl.appendChild(pair); };
    add('Sealed at', fmtTime(res.seal.t));
    if (rec && rec.domains && rec.domains.length) add('Web addresses proved', rec.domains.join(', '));
    add('File', name);
    if (res.checks) {
      add('Seal', res.checks.signature ? 'Genuine' : 'Not genuine');
      add('Contents', res.checks.content === null ? 'Not checked' : res.checks.content ? 'Unchanged' : 'Changed');
      add('Our records', REGISTRY[res.checks.registry] || 'Not checked');
    }
    add('Seal number', res.seal.id);
    card.appendChild(dl);
    if (res.seal.p === 'user') { const rp = el('p', 'cap'); const a = el('a', null, 'Report this seal'); a.href = '/v/' + encodeURIComponent(res.seal.id) + '#report'; rp.append('Something wrong? ', a, '.'); card.appendChild(rp); }
  }
  if (res.records && res.records.length) { const g = el('div', 'recs'); res.records.forEach((r) => g.appendChild(recordCard(r))); card.appendChild(g); }
  box.appendChild(card);
  card.scrollIntoView({ block: 'nearest' });
}

// ---------- the check-a-file page ----------
// The same result, told by the page itself: a headline, a picture and four pills. Nothing the card above says is left out.
const onVerifyPage = document.body.hasAttribute('data-verify');
const GOOD = ['genuine', 'registered'], BAD = ['altered', 'added', 'revoked'];
const HEADS = { alike: 'It looks like a sealed picture.', registered: 'This exact file was sealed.', altered: 'That’s not what was sealed.', added: 'Something was added after sealing.', revoked: 'This seal was withdrawn.', 'unknown-key': 'We don’t know this seal.', 'classical-only': 'Don’t rely on this seal.', 'no-seal': 'No seal on this one.', unreadable: 'We couldn’t read that.' };
const REGISTRY = { registered: 'On record', unregistered: 'No record found', unchecked: 'Not reached', revoked: 'Withdrawn', mismatch: 'Does not match' };

function verdictLook(head, text, say, drop, art, button) {
  const h = $('v-head'); h.textContent = head; h.className = head.length > 22 ? 'long' : '';
  $('v-sub').textContent = text;
  $('v-say').className = 'tile vsay ' + say;
  const zone = $('drop-check'); zone.className = 'tile vdrop drop ' + drop;
  zone.querySelector('px-icon').setAttribute('state', art);
  $('v-pick').textContent = button;
}
function resetVerdict() {
  verdictLook('Checking.', 'Reading your file in this browser.', 'paper', 'blue', 'waiting', 'Choose a file');
  $('v-file').hidden = true; $('v-extra').replaceChildren();
  $('v-rows').replaceChildren(pill('user', '', 'Sealed by', 'Waiting'), pill('cal', '', 'Sealed on', 'Waiting'), pill('file', '', 'Contents', 'Waiting'), pill('tick', '', 'Seal', 'Waiting'));
}
// the row for the part that does not match
function brokenPill(li) {
  li.classList.add('f-part');
  return li;
}
function trustTags(seal, rec) {
  const tags = el('span', 'tags');
  if (seal.p !== 'user') tags.appendChild(el('span', 'tag good', 'Issued by Seal or a partner product'));
  else {
    if (rec && rec.emailDomainVerified) tags.appendChild(el('span', 'tag good', 'Web address proved'));
    else tags.appendChild(el('span', 'tag warn', 'Not verified'));
    if (rec && rec.sealerNew) tags.appendChild(el('span', 'tag bad', 'New account'));
    if (rec && rec.sealerSince) tags.appendChild(el('span', 'tag', 'Account since ' + rec.sealerSince));
  }
  return tags;
}
function showVerdict(res, name) {
  const s = res.status, seal = res.seal, checks = res.checks;
  const rec = res.record || (seal && checks && checks.record);
  const records = res.records || [];
  const first = records.find((r) => !r.revoked) || records[0];
  const good = GOOD.includes(s), bad = BAD.includes(s);
  // "the real one" is only said when the sealer is a product or has proved a domain; anyone can seal with any email address
  const known = seal && (seal.p !== 'user' || (rec && rec.emailDomainVerified && !rec.sealerNew));
  const head = s === 'genuine' ? (known ? 'It’s the real one.' : 'Unchanged since it was sealed.') : (HEADS[s] || 'Result');
  verdictLook(head, plain(res.message), good ? 'blue' : bad ? 'pink' : 'stone', good ? 'paper' : bad && s !== 'revoked' ? 'blush' : 'paper', good ? 'real' : s === 'altered' || s === 'added' ? 'changed' : 'none', s === 'no-seal' || s === 'unreadable' ? 'Try another file' : 'Check another');
  $('v-file').textContent = 'File: ' + name; $('v-file').hidden = false;

  const rows = [];
  if (seal) {
    const tags = trustTags(seal, rec);
    const who = seal.p === 'user' ? seal.by : (NAMES[seal.p] || seal.p);
    const small = el('small'); small.appendChild(tags);
    rows.push(pill('user', 'f-pink', 'Sealed by', who, small));
    rows.push(pill('cal', 'f-paper', 'Sealed on', fmtTime(seal.t)));
    const changed = s === 'added' || (checks && checks.content === false);
    const contents = pill('file', changed ? '' : checks && checks.content ? 'f-blue' : 'f-stone', 'Contents', s === 'added' ? 'Added to' : changed ? 'Changed' : checks && checks.content ? 'Unchanged' : 'Not checked');
    rows.push(changed ? brokenPill(contents) : contents);
    const sig = !checks ? 'Not checked' : checks.signature ? 'Genuine' : 'Not genuine';
    rows.push(pill('tick', checks && checks.signature === false ? 'f-pink' : 'f-grey', 'Seal', sig));
  } else if (s === 'alike') {
    const small = el('small'); small.appendChild(trustTags(first, first));
    rows.push(pill('user', 'f-pink', 'Original sealed by', first.by, small));
    rows.push(pill('cal', 'f-paper', 'Original sealed on', fmtTime(first.t)));
    rows.push(brokenPill(pill('file', '', 'Contents', 'Not the same file')));
    rows.push(pill('tick', 'f-stone', 'Record', first.revoked ? 'Withdrawn' : 'Looks alike'));
  } else if (first) {
    const small = el('small'); small.appendChild(trustTags(first, first));
    rows.push(pill('user', 'f-pink', 'Sealed by', first.p === 'user' ? first.by : (NAMES[first.p] || first.p), small));
    rows.push(pill('cal', 'f-paper', 'Sealed on', fmtTime(first.t)));
    rows.push(pill('file', 'f-blue', 'Contents', 'Unchanged'));
    rows.push(pill('tick', 'f-grey', 'Record', first.revoked ? 'Withdrawn' : 'On record'));
  } else {
    rows.push(pill('user', '', 'Sealed by', 'No record'), pill('cal', '', 'Sealed on', 'No record'), pill('file', '', 'Contents', 'Cannot tell'), pill('tick', '', 'Seal', 'None'));
  }
  $('v-rows').replaceChildren(...rows);

  const extra = $('v-extra'); extra.replaceChildren();
  if (seal) {
    extra.appendChild(el('p', 'vnote', seal.p === 'user' && !(rec && rec.emailDomainVerified)
      ? 'Anyone can sign up with any email address, so this only tells you which address sealed it. It does not tell you who the person is, and it does not show the file is safe or true.'
      : 'A seal shows the file is unchanged since it was sealed. It does not show the file is safe or true.'));
    const d = el('details', 'plain'); d.appendChild(el('summary', null, 'All the details'));
    const dl = el('dl');
    const add = (k, val) => { const pair = el('div', 'pair'); pair.append(el('dt', null, k), el('dd', null, val)); dl.appendChild(pair); };
    if (rec && rec.domains && rec.domains.length) add('Web addresses proved', rec.domains.join(', '));
    add('File', name);
    if (checks) {
      add('Contents', checks.content === null || checks.content === undefined ? 'Not checked' : checks.content ? 'Unchanged' : 'Changed');
      add('Our records', REGISTRY[checks.registry] || 'Not checked');
    }
    add('Seal number', seal.id);
    d.appendChild(dl); extra.appendChild(d);
    if (seal.p === 'user') { const rp = el('p', 'vnote', 'Something wrong? '); const a = el('a', null, 'Report this seal'); a.href = '/v/' + encodeURIComponent(seal.id) + '#report'; rp.append(a, '.'); extra.appendChild(rp); }
  } else if (s === 'alike') {
    extra.appendChild(el('p', 'vnote', 'The sealed pictures this one looks like, oldest first. A match does not show who took the picture, or that it is safe or true.'));
    const g = el('div', 'recs'); records.forEach((r) => g.appendChild(recordCard(r))); extra.appendChild(g);
  } else if (records.length) {
    extra.appendChild(el('p', 'vnote', 'This file carries no seal of its own, so this comes from the record of its exact fingerprint. It does not show the file is safe or true.'));
    const g = el('div', 'recs'); records.forEach((r) => g.appendChild(recordCard(r))); extra.appendChild(g);
  }
  $('v-say').closest('.vgrid').scrollIntoView({ block: 'nearest' });
}

// ---------- check ----------
// One file, or a file with its .seal.json certificate dropped together.
let latest = 0; // if a second file is dropped while the first is still being read, only the second is shown
async function checkFiles(list) {
  const files = [...list];
  if (!files.length) return;
  const turn = ++latest;
  if (onVerifyPage) resetVerdict();
  const side = files.find((f) => /\.seal\.json$/i.test(f.name));
  if (!side) return check(files[0], turn);
  const main = files.find((f) => f !== side);
  const out = $('out-check'); out.replaceChildren();
  let sidecar; try { sidecar = JSON.parse(await side.text()); } catch { showResult(out, { status: 'unreadable', message: 'That certificate could not be read.' }, side.name); return; }
  if (!main) { showResult(out, { status: 'no-seal', message: 'That is a seal certificate. Drop the file it was made for together with it, to check them.' }, side.name); return; }
  $('busy-check').hidden = false;
  try { await keysReady; const { bytes } = await readFile(main); const res = await scanSidecar(bytes, sidecar, { keys, lookup, policy }); if (turn === latest) showResult(out, res, main.name); }
  catch (e) { if (turn === latest) showResult(out, { status: 'unreadable', message: e.message || 'This file could not be read.' }, main.name); }
  if (turn === latest) $('busy-check').hidden = true;
}
// A chat or social app remakes a picture and drops its seal. This finds sealed pictures that look the same, and never calls that genuine.
async function lookAlike(bytes) {
  const look = await lookOf(bytes);
  if (!look) return null;
  const { seals } = await api('/v1/like', look).catch(() => ({}));
  if (!seals || !seals.length) return null;
  const message = seals.some((s) => !s.revoked)
    ? 'This is not the sealed file. It looks like a copy of a picture that was sealed, perhaps resized by a chat or social app. Colours, names, amounts or other small details may have been changed, so compare it with the original or ask the sealer for it.'
    : 'This is not the sealed file. It looks like a copy of a picture that was sealed, but that seal has since been withdrawn.';
  return { status: 'alike', message, records: seals };
}
async function check(file, turn) {
  const out = $('out-check'); out.replaceChildren();
  if (!file) return;
  $('busy-check').hidden = false;
  try {
    await keysReady;
    const { bytes, h } = await readFile(file);
    let res = null;
    if (sniff(bytes)) res = await scan(bytes, { PDFLib: window.PDFLib, keys, lookup, policy });
    // only a PDF can fail to open as one: a photo, video or ZIP with no seal inside simply has none
    if (res && res.status === 'unreadable' && sniff(bytes) !== 'pdf') res = null;
    if (!res || res.status === 'no-seal' || res.status === 'unreadable') {
      const r = await fetch('/v1/by-hash?h=' + h).then((x) => x.json()).catch(() => ({ seals: [] }));
      if (r.seals && r.seals.length) {
        const live = r.seals.filter((s) => !s.revoked);
        res = { status: live.length ? 'registered' : 'revoked', message: live.length ? 'This exact file was sealed. Nothing in it has changed since.' : 'This exact file was sealed, but every seal on it has been withdrawn.', records: r.seals };
      } else if (!res) res = { status: 'no-seal', message: 'No seal was found for this file.' };
      else if (res.status === 'no-seal') res = { status: 'no-seal', message: 'This file carries no seal and its exact fingerprint was never sealed. If it should have been, it may have been changed.' };
    }
    if (res.status === 'no-seal') res = (await lookAlike(bytes)) || res;
    if (turn === latest) showResult(out, res, file.name);
  } catch (e) {
    if (turn === latest) showResult(out, { status: 'unreadable', message: e.message || 'This file could not be read.' }, file.name);
  }
  if (turn === latest) $('busy-check').hidden = true;
}

// ---------- account ----------
let me = null;
function gate(box, onDone) {
  let email = '';
  const step1 = (msg) => {
    box.replaceChildren();
    const f = el('form'); f.noValidate = true;
    f.appendChild(el('p', 'cap', 'Sign in with your email address to seal files. We email you an 8 digit code. There is no password.'));
    const l = el('label', 'fl', 'Email address'); l.htmlFor = 'g-email';
    const i = el('input', 'field'); i.id = 'g-email'; i.type = 'email'; i.autocomplete = 'email'; i.value = email;
    const er = el('p', 'err', msg || ''); er.setAttribute('role', 'alert');
    const b = el('button', 'btn', 'Email me a code'); b.type = 'submit';
    const actions = el('div', 'formrow'); actions.appendChild(b); f.append(l, i, er, actions);
    if (hasPk) { const pk = el('button', 'btn ghost', 'Sign in with a passkey'); pk.type = 'button'; actions.appendChild(pk);
      pk.onclick = async () => { pk.disabled = true; er.textContent = ''; try { onDone(await passkeyLogin()); } catch (x) { pk.disabled = false; er.textContent = x.message; } }; }
    f.onsubmit = async (e) => { e.preventDefault(); email = i.value.trim(); if (!email) { er.textContent = 'Enter your email address.'; return; } b.disabled = true; er.textContent = '';
      try { await api('/v1/auth/request', { email }); step2(); } catch (x) { b.disabled = false; er.textContent = x.message; } };
    box.appendChild(f); i.focus();
  };
  const step2 = (msg) => {
    box.replaceChildren();
    const f = el('form'); f.noValidate = true;
    f.appendChild(el('p', 'cap', 'We sent an 8 digit code to ' + email + '. It works for 10 minutes.'));
    const l = el('label', 'fl', '8 digit code'); l.htmlFor = 'g-code';
    const i = el('input', 'field'); i.id = 'g-code'; i.inputMode = 'numeric'; i.autocomplete = 'one-time-code'; i.maxLength = 8;
    const er = el('p', 'err', msg || ''); er.setAttribute('role', 'alert');
    const row = el('div', 'formrow');
    const b = el('button', 'btn', 'Sign in'); b.type = 'submit';
    const back = el('button', 'linkbtn', 'Use a different email'); back.type = 'button'; back.onclick = () => step1();
    row.append(b, back); f.append(l, i, er, row);
    f.onsubmit = async (e) => { e.preventDefault(); const c = i.value.replace(/\s+/g, ''); if (!/^\d{8}$/.test(c)) { er.textContent = 'Enter the 8 digit code.'; return; } b.disabled = true; er.textContent = '';
      try { const d = await api('/v1/auth/verify', { email, code: c }); onDone(d.email); } catch (x) { b.disabled = false; er.textContent = x.message; i.select(); } };
    box.appendChild(f); i.focus();
  };
  step1();
}

function drawAcct() {
  const a = $('acct'); a.replaceChildren();
  if (!me) { const into = el('a', 'btn ghost', 'Sign in'); into.href = '/app#seal'; a.appendChild(into); return; }
  a.appendChild(el('span', 'cap', me));
  const mine = el('a', 'btn ghost', 'Your sealed files'); mine.href = '/my-seals'; a.appendChild(mine);
  if (hasPk && meInfo.passkeys > 0 && !meInfo.withPasskey) { const u = el('button', 'btn ghost', 'Use your passkey'); u.type = 'button'; u.onclick = async () => { u.disabled = true; try { await passkeyLogin(); refresh(); } catch { u.disabled = false; } }; a.appendChild(u); }
  const out = el('button', 'btn ghost', 'Sign out'); out.type = 'button';
  out.onclick = async () => {
    await api('/v1/auth/logout', {}).catch(() => {}); me = null; refresh();
    const menu = $('menu'); if (menu.getAttribute('aria-expanded') === 'true') menu.click();
    const said = el('p', 'ok', 'You are signed out.'); said.setAttribute('role', 'status'); $('seal-box').prepend(said);
    $('seal-box').scrollIntoView({ block: 'center' });
  };
  a.appendChild(out);
}

// ---------- seal ----------
function drawSealBox() {
  const box = $('seal-box'); box.replaceChildren();
  if (!me) {
    const g = el('div', 'gate'); box.appendChild(g);
    gate(g, () => load());
    return;
  }
  box.appendChild(el('p', 'cap', 'Drop a file. Its fingerprint is made here in your browser; the file is not uploaded. A PDF gets the seal added inside it, which you then download.'));
  const drop = el('div', 'drop');
  drop.appendChild(el('p', null, 'A PDF or any file.'));
  const lab = el('label', 'btn', 'Choose a file'); lab.htmlFor = 'file-seal';
  const inp = el('input'); inp.type = 'file'; inp.id = 'file-seal';
  drop.append(inp, lab, el('p', null, 'or drop it here.'));
  const tl = el('label', 'fl', 'Title (optional, only you can see it)'); tl.htmlFor = 'seal-title';
  const title = el('input', 'field'); title.id = 'seal-title'; title.type = 'text'; title.maxLength = 80; title.placeholder = 'For example: Lease agreement 2026';
  const stl = el('label', 'cap'); const stampBox = el('input'); stampBox.type = 'checkbox'; stampBox.checked = true; stampBox.id = 'stamp-check';
  stl.append(stampBox, ' For a PDF, add a visible QR code and seal mark in the corner of the last page, so anyone holding a printed copy can check it.');
  const go = el('button', 'btn', 'Seal this file'); go.type = 'button'; go.disabled = true;
  const info = el('p', 'cap', 'No file chosen.');
  const lkl = el('label', 'cap'); const lookBox = el('input'); lookBox.type = 'checkbox'; lookBox.checked = true; lookBox.id = 'look-check';
  lkl.append(lookBox, ' Find this picture again after a chat or social app resizes it. Seal keeps a short code of how it looks, not the picture.'); lkl.hidden = true;
  const er = el('p', 'err'); er.setAttribute('role', 'alert');
  const out = el('div', 'sealout'); out.setAttribute('aria-live', 'polite');
  box.append(drop, info, tl, title, lkl, stl, go, er, out);
  let picked = null;
  const choose = async (file) => {
    out.replaceChildren(); er.textContent = ''; lkl.hidden = true; go.disabled = true;
    if (!file) return;
    try { const read = await readFile(file); picked = { file, ...read, look: await lookOf(read.bytes) }; lkl.hidden = !picked.look; info.textContent = file.name + ' · fingerprint ready'; go.disabled = false; }
    catch (e) { picked = null; info.textContent = 'No file chosen.'; go.disabled = true; er.textContent = e.message; }
  };
  inp.onchange = () => choose(inp.files[0]);
  ['dragenter', 'dragover'].forEach((n) => drop.addEventListener(n, (e) => { e.preventDefault(); drop.classList.add('over'); }));
  ['dragleave', 'drop'].forEach((n) => drop.addEventListener(n, (e) => { e.preventDefault(); drop.classList.remove('over'); }));
  drop.addEventListener('drop', (e) => choose(e.dataTransfer.files[0]));
  go.onclick = async () => {
    if (!picked) return;
    go.disabled = true; er.textContent = ''; out.replaceChildren(el('p', 'cap', 'Sealing.'));
    try {
      // A visible mark has to be part of the file before it is fingerprinted, so the seal covers it. Its QR code
      // carries the seal's own address, which is why the id is reserved first.
      let reservedId;
      if (sniff(picked.bytes) === 'pdf' && stampBox.checked) {
        reservedId = (await api('/v1/seal/reserve', {})).id;
        const stamped = await stampPdf(picked.bytes, { id: reservedId, url: location.origin + '/v/' + reservedId }, window.PDFLib);
        picked = { ...picked, bytes: stamped, h: await sha256Hex(stamped) };
      }
      const kept = picked.look && lookBox.checked ? picked.look : null;
      const r = await api('/v1/seal', { h: picked.h, title: title.value, ...(reservedId ? { id: reservedId } : {}), ...(kept ? { look: kept } : {}) });
      const seal = r.seal;
      out.replaceChildren();
      const done = el('div', 'result');
      const v = el('div', 'verdict genuine'); v.append(el('h2', null, 'Sealed'), el('p', null, (r.again ? 'This file was already sealed by you. ' : '') + 'Seal ' + seal.id + ', ' + fmtTime(seal.t) + '.'));
      done.appendChild(v);
      const row = el('div', 'row');
      const kind = sniff(picked.bytes);
      const base = picked.file.name.replace(/(\.[A-Za-z0-9]{1,5})$/, ''), ext = (picked.file.name.match(/(\.[A-Za-z0-9]{1,5})$/) || ['', ''])[1];
      if (kind) {
        const dl = el('button', 'btn', kind === 'pdf' ? 'Download sealed PDF' : 'Download sealed file'); dl.type = 'button';
        let tsc = null;
        if (kind === 'pdf') {
          const tsl = el('label', 'cap'); tsc = el('input'); tsc.type = 'checkbox'; tsc.checked = true; tsc.id = 'ts-check';
          tsl.append(tsc, ' Also add an independent time stamp that PDF readers such as Acrobat can show.');
          done.appendChild(tsl);
        } else {
          done.appendChild(el('p', 'cap', 'The seal is added after the end of your file and does not change how it opens. Chat and social apps remake photos and videos and drop it.' + (kept ? ' Seal can still find a resized copy of this picture, but not a cropped one or a screenshot of it.' : ' To keep it, send the file as a document.')));
        }
        const stamp = async (digest) => {
          const r = await api('/v1/timestamp', { d: [...digest].map((x) => x.toString(16).padStart(2, '0')).join('') });
          return Uint8Array.from(atob(r.tsr), (c) => c.charCodeAt(0));
        };
        dl.onclick = async () => {
          dl.disabled = true; er.textContent = '';
          try {
            let bytes = await embedAny(picked.bytes, seal, window.PDFLib);
            if (tsc && tsc.checked) { try { bytes = await addDocTimeStamp(bytes, { stamp, PDFLib: window.PDFLib }); } catch (e) { er.textContent = 'The time stamp could not be added (' + e.message + '). Your file is sealed and was downloaded without it.'; } }
            download(bytes, base + '.sealed' + ext, kind === 'pdf' ? 'application/pdf' : (picked.file.type || 'application/octet-stream'));
          } catch (e) { er.textContent = e.message; }
          dl.disabled = false;
        };
        row.appendChild(dl);
      } else {
        done.appendChild(el('p', 'cap', 'This kind of file cannot carry a seal inside it, so we keep the seal in our records. Anyone can check this exact file by dropping it on this page. Keep the file unchanged. Download the certificate too: with the file it proves the seal even without our records.'));
      }
      const cert = el('button', 'btn ghost', 'Download certificate'); cert.type = 'button';
      cert.onclick = () => download(JSON.stringify(makeSidecar(seal, picked.file.name, picked.bytes.length), null, 2), picked.file.name + '.seal.json', 'application/json');
      const link = el('a', 'btn ghost', 'Open seal page'); link.href = '/v/' + encodeURIComponent(seal.id);
      row.append(cert, link); done.appendChild(row);
      out.appendChild(done);
      api('/v1/mine').then(drawMine).catch(() => {});
    } catch (e) { go.disabled = false; out.replaceChildren(); er.textContent = e.message; }
  };
}

// ---------- my seals + domains ----------
function drawMine(d) {
  $('mine-sec').hidden = false;
  $('mine-cap').textContent = `Your newest seals. ${d.today} of ${d.limit} used today.`;
  const rows = $('mine-rows'); rows.replaceChildren();
  if (!d.seals.length) { rows.appendChild(pill('file', '', 'You have not sealed anything yet.')); return; }
  d.seals.slice(0, 3).forEach((x) => {
    const small = el('small', null, fmtTime(x.t) + ', seal ');
    const a = el('a', null, x.id); a.href = '/v/' + encodeURIComponent(x.id); small.appendChild(a);
    const li = pill('file', x.revoked ? '' : 'f-paper', x.title || 'Untitled', x.revoked ? 'Withdrawn' : 'Valid', small);
    if (!x.revoked) {
      const b = el('button', 'linkbtn', 'Withdraw'); b.type = 'button'; let sure = false;
      b.onclick = async () => { if (!sure) { sure = true; b.textContent = 'Press again to withdraw'; return; } b.disabled = true; try { await api('/v1/revoke', { id: x.id }); load(); } catch { b.disabled = false; b.textContent = 'Try again'; } };
      li.appendChild(b);
    }
    rows.appendChild(li);
  });
}

async function drawDomains() {
  $('dom-sec').hidden = false;
  const box = $('dom-list'); box.replaceChildren();
  const d = await api('/v1/domains').catch(() => ({ domains: [] }));
  d.domains.forEach((x) => {
    const c = el('div', 'rec');
    const top = el('div'); top.append(el('code', null, x.domain), ' ', el('span', 'tag ' + (x.verified ? 'good' : ''), x.verified ? 'Verified' : 'Not verified yet'));
    c.appendChild(top);
    if (!x.verified) {
      c.appendChild(el('span', null, 'In your web address settings, add a TXT record named ' + x.name + ' with this value:'));
      c.appendChild(el('code', null, x.value));
      const chk = el('button', 'btn ghost', 'Check now'); chk.type = 'button';
      const msg = el('span', 'cap');
      chk.onclick = async () => { chk.disabled = true; msg.textContent = ''; try { const r = await api('/v1/domains/check', { domain: x.domain }); if (r.verified) drawDomains(); else { msg.textContent = r.message || 'Not found yet.'; chk.disabled = false; } } catch (e) { msg.textContent = e.message; chk.disabled = false; } };
      c.append(chk, msg);
    }
    const rm = el('button', 'linkbtn', 'Remove'); rm.type = 'button'; rm.onclick = async () => { await api('/v1/domains/remove', { domain: x.domain }).catch(() => {}); drawDomains(); };
    c.appendChild(rm);
    box.appendChild(c);
  });
}
if ($('dom-add')) $('dom-add').onclick = async () => {
  const er = $('dom-err'); er.textContent = '';
  try { await api('/v1/domains/add', { domain: $('dom-input').value }); $('dom-input').value = ''; drawDomains(); } catch (e) { er.textContent = e.message; }
};

// ---------- developers: API keys and webhooks ----------
function copyBox(text) {
  const c = el('div', 'rec');
  const code = el('code', null, text);
  const b = el('button', 'btn ghost', 'Copy'); b.type = 'button';
  b.onclick = () => { try { navigator.clipboard.writeText(text).then(() => { b.textContent = 'Copied'; }, () => { b.textContent = 'Select and copy'; }); } catch { b.textContent = 'Select and copy'; } };
  c.append(code, b);
  return c;
}
async function drawPasskeys() {
  const sec = $('pk-sec');
  if (!hasPk) { sec.hidden = true; return; }
  sec.hidden = false;
  const list = $('pk-list'); list.replaceChildren();
  const d = await api('/v1/passkeys').catch(() => ({ passkeys: [] }));
  $('pk-cap').textContent = d.passkeys.length
    ? 'You have a passkey. Closing your account and using the developer tools now need it, so a stolen emailed code is not enough.'
    : 'A passkey signs you in with your fingerprint, face or device PIN, and is safer than an emailed code. Once you add one, closing your account and using the developer tools need it too.';
  d.passkeys.forEach((k) => {
    const c = el('div', 'rec');
    c.append(el('code', null, k.label), el('span', null, 'Added ' + fmtTime(k.created) + (k.lastUsed ? ' · last used ' + fmtTime(k.lastUsed) : ' · not used yet')));
    const b = el('button', 'linkbtn', 'Remove'); b.type = 'button'; let sure = false;
    b.onclick = async () => { if (!sure) { sure = true; b.textContent = 'Press again to remove'; return; } try { await api('/v1/passkey/remove', { id: k.id }); await readMe(); drawAcct(); drawPasskeys(); } catch (x) { $('pk-err').textContent = x.message; } };
    c.appendChild(b); list.appendChild(c);
  });
}
$('pk-add')?.addEventListener('click', async () => {
  const err = $('pk-err'); err.textContent = ''; const b = $('pk-add'); b.disabled = true;
  try { await passkeyAdd($('pk-label').value.trim() || 'Passkey'); $('pk-label').value = ''; await readMe(); drawAcct(); drawPasskeys(); }
  catch (x) { err.textContent = x.message; }
  b.disabled = false;
});

async function drawDev() {
  $('dev-sec').hidden = false;
  const kl = $('key-list'); kl.replaceChildren();
  const ks = await api('/v1/keys').catch(() => ({ keys: [] }));
  ks.keys.forEach((k) => {
    const c = el('div', 'rec');
    const top = el('div'); top.append(el('code', null, 'sk_' + k.id + '...'), ' ', el('span', 'tag ' + (k.revoked ? 'bad' : 'good'), k.revoked ? 'Revoked' : 'Active'));
    c.append(top, el('span', null, k.label + ' · made ' + fmtTime(k.created) + (k.lastUsed ? ' · last used ' + fmtTime(k.lastUsed) : ' · never used')));
    if (!k.revoked) { const b = el('button', 'linkbtn', 'Revoke'); b.type = 'button'; let sure = false; b.onclick = async () => { if (!sure) { sure = true; b.textContent = 'Press again to revoke'; return; } await api('/v1/keys/revoke', { id: k.id }).catch(() => {}); drawDev(); }; c.appendChild(b); }
    kl.appendChild(c);
  });
  const hl = $('hook-list'); hl.replaceChildren();
  const hs = await api('/v1/webhooks').catch(() => ({ webhooks: [] }));
  hs.webhooks.forEach((h) => {
    const c = el('div', 'rec');
    c.append(el('code', null, h.url), el('span', null, 'Events: ' + h.events.join(', ')));
    c.appendChild(el('span', 'cap', h.recent.length ? 'Recent: ' + h.recent.map((r) => r.type + ' ' + (r.status || 'failed')).join(', ') : 'No deliveries yet.'));
    const row = el('div'); row.style.display = 'flex'; row.style.gap = '1rem';
    const t = el('button', 'linkbtn', 'Send a test'); t.type = 'button'; t.onclick = async () => { t.disabled = true; try { await api('/v1/webhooks/test', { id: h.id }); } catch { /* shown in recent */ } drawDev(); };
    const r = el('button', 'linkbtn', 'Remove'); r.type = 'button'; r.onclick = async () => { await api('/v1/webhooks/remove', { id: h.id }).catch(() => {}); drawDev(); };
    row.append(t, r); c.appendChild(row); hl.appendChild(c);
  });
}
if ($('key-add')) $('key-add').onclick = async () => {
  const er = $('key-err'); er.textContent = '';
  try { const r = await api('/v1/keys', { label: $('key-label').value }); $('key-label').value = ''; const box = $('key-new'); box.replaceChildren(el('p', 'cap', 'Copy this key now. It is not shown again.'), copyBox(r.key)); drawDev(); } catch (e) { er.textContent = e.message; }
};
if ($('hook-add')) $('hook-add').onclick = async () => {
  const er = $('hook-err'); er.textContent = '';
  try { const r = await api('/v1/webhooks', { url: $('hook-url').value }); $('hook-url').value = ''; const box = $('hook-new'); box.replaceChildren(el('p', 'cap', 'Copy the signing secret now. It is not shown again.'), copyBox(r.secret)); drawDev(); } catch (e) { er.textContent = e.message; }
};

// Anyone can report a seal. The operator reads reports and can withdraw a seal.
function reportForm(rec) {
  const d = el('details'); d.id = 'report';
  d.appendChild(el('summary', null, 'Report this seal'));
  const f = el('form'); f.noValidate = true; f.style.display = 'grid'; f.style.gap = '0.75rem';
  f.appendChild(el('p', 'cap', 'Does this seal look like it is being used to mislead people, for example on a forged document? Tell us. We read every report.'));
  const l1 = el('label', 'fl', 'What is wrong'); l1.htmlFor = 'rp-reason';
  const t = el('textarea', 'field'); t.id = 'rp-reason'; t.rows = 4; t.maxLength = 1000;
  const l2 = el('label', 'fl', 'Your email, if you want a reply (optional)'); l2.htmlFor = 'rp-contact';
  const c = el('input', 'field'); c.id = 'rp-contact'; c.type = 'text'; c.maxLength = 120; c.autocomplete = 'email';
  const er = el('p', 'err'); er.setAttribute('role', 'alert');
  const b = el('button', 'btn', 'Send report'); b.type = 'submit';
  const wrap = el('div'); wrap.appendChild(b);
  f.append(l1, t, l2, c, er, wrap);
  f.onsubmit = async (e) => {
    e.preventDefault();
    if (t.value.trim().length < 10) { er.textContent = 'Tell us what is wrong, in a sentence or two.'; return; }
    b.disabled = true; er.textContent = '';
    try { await api('/v1/report', { p: rec.p, id: rec.id, reason: t.value.trim(), contact: c.value.trim() }); f.replaceChildren(el('p', 'ok', 'Thank you. We read every report.')); }
    catch (x) { b.disabled = false; er.textContent = x.message; }
  };
  d.appendChild(f);
  if (location.hash === '#report') d.open = true;
  return d;
}

// ---------- one seal's own page ----------
async function showSealPage(id) {
  const box = $('view-seal-page'); box.hidden = false; box.replaceChildren(el('p', 'cap', 'Looking up the seal.'));
  // a product's seal is opened with ?p=keystone; anything else is a person's seal
  const wanted = new URLSearchParams(location.search).get('p');
  const prod = wanted && wanted !== 'seal' && NAMES[wanted] ? wanted : 'user';
  const rec = await lookup(prod, id);
  box.replaceChildren();
  const card = el('div', 'result');
  const found = !!(rec && rec.registered);
  document.querySelector('.hero px-icon').setAttribute('name', found && !rec.revoked ? 'tick' : 'ask');
  $('page-head').textContent = !found ? 'Not found.' : rec.revoked ? 'Withdrawn.' : 'Sealed.';
  $('page-lede').textContent = !found ? 'There is no seal with the id ' + id + '.' : rec.revoked ? 'The sealer has withdrawn this seal.' : 'This seal is on record. Drop the file in the Check a file box to see whether it is the file that was sealed.';
  if (!found) {
    const v = el('div', 'verdict no-seal'); v.append(el('h2', null, 'Not found'), el('p', null, 'There is no seal with the id ' + id + '.')); card.appendChild(v);
  } else {
    const v = el('div', 'verdict ' + (rec.revoked ? 'revoked' : 'genuine'));
    v.append(el('h2', null, rec.revoked ? 'Withdrawn' : 'Sealed'), el('p', null, rec.revoked ? 'The sealer has withdrawn this seal.' : 'This seal is on record. Drop the file on the Check a file box below to see whether it is the file that was sealed.'));
    card.appendChild(v);
    const dl = el('dl');
    const add = (k, val) => { const pair = el('div', 'pair'); pair.append(el('dt', null, k), el('dd', null, val)); dl.appendChild(pair); };
    add('Sealed by', whoLine(rec)); add('Sealed at', fmtTime(rec.t));
    if (rec.domains.length) add('Web addresses proved', rec.domains.join(', '));
    add('Seal number', rec.id);
    if (rec.log) add('Public log', 'Line ' + (rec.log.index + 1));
    card.appendChild(dl);
    const tech = el('details', 'plain'); tech.appendChild(el('summary', null, 'Files for developers'));
    const tl = el('dl'); const fp = el('div', 'pair'); fp.append(el('dt', null, 'Fingerprint'), el('dd', null, rec.h)); tl.appendChild(fp); tech.appendChild(tl);
    const row = el('div', 'row');
    const credLink = el('a', 'btn ghost', 'Digital credential'); credLink.href = '/v1/credential?p=' + prod + '&id=' + encodeURIComponent(rec.id);
    row.appendChild(credLink);
    if (rec.log) { const pl = el('a', 'btn ghost', 'Proof it is in the log'); pl.href = '/v1/log/proof?p=' + prod + '&id=' + encodeURIComponent(rec.id); row.appendChild(pl); }
    tech.appendChild(row);
    card.appendChild(tech);
    card.appendChild(reportForm(rec));
  }
  box.appendChild(card);
  // checking a file here also tells you whether it is this seal's file
  $('check').querySelector('.cap').textContent = 'Drop the file you were given. If this seal was made for it, you will see the seal in the result.';
}

// ---------- start ----------
async function load() {
  try { await readMe(); if (!me) throw new Error('x'); } catch { me = null; }
  refresh();
}
async function refresh() {
  drawAcct();
  drawSealBox();
  if (me) {
    api('/v1/mine').then(drawMine).catch(() => {});
    drawDomains();
    drawPasskeys();
    drawDev();
  } else { $('pk-sec').hidden = true; $('mine-sec').hidden = true; $('dom-sec').hidden = true; $('dev-sec').hidden = true; $('key-new').replaceChildren(); $('hook-new').replaceChildren(); $('key-list').replaceChildren(); $('hook-list').replaceChildren(); }
}

$('file-check').addEventListener('change', (e) => checkFiles(e.target.files));
const dc = $('drop-check');
['dragenter', 'dragover'].forEach((n) => dc.addEventListener(n, (e) => { e.preventDefault(); dc.classList.add('over'); }));
['dragleave', 'drop'].forEach((n) => dc.addEventListener(n, (e) => { e.preventDefault(); dc.classList.remove('over'); }));
dc.addEventListener('drop', (e) => checkFiles(e.dataTransfer.files));

// ---------- arriving from a product's /verify ----------
// A file made before its product started sealing carries no seal, so those products keep their older checker.
const OLDER = { fieldstone: 'https://fieldstone.extrafemi.com/verify-older', signsecure: 'https://esign.extrafemi.com/verify-older', touchstone: 'https://touchstone.extrafemi.com/#/verify-older' };
function showFrom() {
  const p = new URLSearchParams(location.search).get('p');
  if (p === 'seal' || !Object.hasOwn(NAMES, p || '')) return;
  $('from-head').textContent = 'From ' + NAMES[p] + '?';
  const lines = [el('p', null, 'You are in the right place. Drop the file exactly as you downloaded it.')];
  if (OLDER[p]) {
    const more = el('p', 'cap', 'No seal found, or checking pasted text? ');
    const a = el('a', null, 'Use the older ' + NAMES[p] + ' checker'); a.href = OLDER[p];
    more.appendChild(a); lines.push(more);
  }
  $('from-text').replaceChildren(...lines);
}
if ($('from')) showFrom();

// ---------- arriving from the public log ----------
// A line in the log opens here as a result. A file chosen there is checked here, in full.
async function showRecord(h) {
  resetVerdict();
  const r = await fetch('/v1/by-hash?h=' + h).then((x) => x.json()).catch(() => null);
  if (!latest) {
    const records = (r && r.seals) || [];
    const first = records.find((x) => !x.revoked) || records[0];
    const look = (head, text, say) => verdictLook(head, text, say, 'blue', 'none', 'Check your copy');
    if (!first) {
      look(r ? 'Nothing with that number.' : 'We couldn’t read that.', r ? 'No seal holds this long number. Drop a file to check it.' : 'The record could not be read just now. Try again in a moment.', 'stone');
      $('v-rows').replaceChildren(pill('user', '', 'Sealed by', 'No record'), pill('cal', '', 'Sealed on', 'No record'), pill('file', '', 'Contents', 'Not checked'), pill('tick', '', 'Record', 'None'));
      return;
    }
    look(first.revoked ? 'This seal was withdrawn.' : 'This seal is on record.', 'This line of the public log belongs to the seal below. Drop your copy to see whether it is the file that was sealed.', first.revoked ? 'pink' : 'paper');
    const small = el('small'); small.appendChild(trustTags(first, first));
    $('v-rows').replaceChildren(
      pill('user', 'f-pink', 'Sealed by', first.p === 'user' ? first.by : (NAMES[first.p] || first.p), small),
      pill('cal', 'f-paper', 'Sealed on', fmtTime(first.t)),
      pill('file', 'f-stone', 'Contents', 'Not checked'),
      pill('tick', 'f-grey', 'Record', first.revoked ? 'Withdrawn' : 'On record'));
    const extra = $('v-extra'), d = el('details', 'plain'), dl = el('dl');
    const add = (k, val) => { const pair = el('div', 'pair'); pair.append(el('dt', null, k), el('dd', null, val)); dl.appendChild(pair); };
    extra.appendChild(el('p', 'vnote', 'A record shows that a file with this long number was sealed. It does not show the file is safe or true.'));
    d.open = true; d.appendChild(el('summary', null, 'All the details'));
    records.forEach((x) => {
      add('Seal number', x.id);
      if (x.log) add('Public log', 'Line ' + (x.log.index + 1));
    });
    add('Long number', h);
    d.appendChild(dl); extra.appendChild(d);
    const open = el('a', 'btn ghost', 'Open the seal page'); open.href = '/v/' + encodeURIComponent(first.id) + (first.p === 'user' ? '' : '?p=' + encodeURIComponent(first.p));
    const back = el('a', 'btn ghost', 'Back to the public log'); back.href = '/public-log';
    const actions = el('div', 'actions'); actions.append(open, back); extra.appendChild(actions);
  }
}
if (onVerifyPage) {
  const q = new URLSearchParams(location.search), h = (q.get('h') || '').toLowerCase();
  if (q.get('from') === 'log') { history.replaceState(null, '', '/verify'); takeFile().then((f) => { if (f) checkFiles([f]); }); }
  else if (/^[a-f0-9]{64}$/.test(h)) showRecord(h);
}

const m = location.pathname.match(/^\/v\/([A-Za-z0-9:_.-]{3,80})$/);
if (m) showSealPage(m[1]);
if ($('seal-box')) load(); // the check-only page has no account parts
