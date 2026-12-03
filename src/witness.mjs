// Asks the witnesses listed in WITNESSES ("name|url|public key base64", comma separated) to cosign a
// checkpoint, following the C2SP tlog-witness protocol, and keeps the cosignatures they return.
import { consistencyProof } from './log.mjs';
import { verifyCosignatures, splitNote } from '../lib/cosign.js';

const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const b64 = (hex) => btoa(String.fromCharCode(...Uint8Array.from(hex.match(/../g), (h) => parseInt(h, 16))));

export const witnessesOf = (env) => (env.WITNESSES || '').split(',').map((x) => x.trim()).filter(Boolean).map((x) => {
  const [name, url, pub] = x.split('|');
  return { name, url: url.replace(/\/$/, ''), pub: unb64(pub), publicKey: pub };
});

async function askOne(env, w, cp) {
  const row = await env.DB.prepare('SELECT size FROM witness_state WHERE url = ?1').bind(w.url).first();
  let old = row ? row.size : 0;
  for (let attempt = 0; attempt < 3; attempt++) {
    if (old > cp.size) return null;
    const proof = old > 0 && old < cp.size ? await consistencyProof(env, old, cp.size) : [];
    const r = await fetch(w.url + '/add-checkpoint', {
      method: 'POST', headers: { 'Content-Type': 'text/plain' },
      body: `old ${old}\n${proof.map(b64).join('\n')}${proof.length ? '\n' : ''}\n${cp.note}`, signal: AbortSignal.timeout(10000),
    });
    if (r.status === 409) { old = Number((await r.text()).trim()); if (!Number.isFinite(old)) return null; continue; }
    if (!r.ok) return null;
    const lines = (await r.text()).split('\n').filter(Boolean);
    const ok = await verifyCosignatures(cp.note.replace(/\n+$/, '') + '\n' + lines.join('\n') + '\n', [w]);
    if (!ok.length) return null;
    await env.DB.prepare('INSERT INTO witness_state (url, size) VALUES (?1, ?2) ON CONFLICT(url) DO UPDATE SET size = ?2').bind(w.url, cp.size).run();
    return lines.find((l) => l.includes(' ' + w.name + ' ')) || lines[0];
  }
  return null;
}

// Returns the cosignature lines that came back and checked out.
export async function cosignCheckpoint(env, cp) {
  const ws = witnessesOf(env);
  const got = [];
  for (const w of ws) { try { const line = await askOne(env, w, cp); if (line) got.push(line); } catch (e) { console.error('witness', w.name, 'failed', e && e.message); } }
  return got;
}
export { splitNote };
