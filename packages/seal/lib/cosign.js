// Witness cosignatures on log checkpoints (C2SP tlog-cosignature, "cosignature/v1").
// A witness is an independent party that checks a log only ever grows and signs each checkpoint it has
// checked. A reader who trusts the witness no longer has to trust the log operator not to show different
// logs to different people.
//   line:   "— <witness name> <base64( key hash(4) || time(8, big endian) || Ed25519 signature(64) )>"
//   signed: "cosignature/v1\ntime <decimal seconds>\n" followed by the checkpoint body
// The key hash is the first 4 bytes of SHA 256(name, 0x0A, 0x04, public key); 0x04 marks this algorithm.
const enc = new TextEncoder();
const b64 = (u8) => { let s = ''; for (const b of u8) s += String.fromCharCode(b); return btoa(s); };
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

export async function cosignKeyHash(name, pub32) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array([...enc.encode(name), 0x0a, 0x04, ...pub32]))).slice(0, 4);
}
const message = (time, body) => enc.encode(`cosignature/v1\ntime ${time}\n${body}`);

// body: the checkpoint text (three lines, each ending in a newline). Returns the signature line.
export async function cosign(body, name, pub32, privateKey, time = Math.floor(Date.now() / 1000)) {
  const sig = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, privateKey, message(time, body)));
  const t = new Uint8Array(8); new DataView(t.buffer).setBigUint64(0, BigInt(time));
  return `— ${name} ${b64(new Uint8Array([...(await cosignKeyHash(name, pub32)), ...t, ...sig]))}\n`;
}

// Splits a note into its body and signature lines.
export function splitNote(note) {
  const at = note.lastIndexOf('\n\n');
  return at < 0 ? null : { body: note.slice(0, at + 1), lines: note.slice(at + 2).split('\n').filter(Boolean) };
}

// witnesses: [{ name, pub: Uint8Array(32) }]. Returns the cosignatures that verify: [{ name, time }].
export async function verifyCosignatures(note, witnesses) {
  const sp = splitNote(note);
  if (!sp) return [];
  const out = [];
  for (const w of witnesses) {
    const key = await crypto.subtle.importKey('raw', w.pub, { name: 'Ed25519' }, false, ['verify']);
    const want = await cosignKeyHash(w.name, w.pub);
    for (const line of sp.lines) {
      const m = /^— (\S+) (\S+)$/.exec(line);
      if (!m || m[1] !== w.name) continue;
      let raw; try { raw = unb64(m[2]); } catch { continue; }
      if (raw.length !== 76 || !want.every((b, i) => b === raw[i])) continue;
      const time = Number(new DataView(raw.buffer, raw.byteOffset + 4, 8).getBigUint64(0));
      if (await crypto.subtle.verify({ name: 'Ed25519' }, key, raw.slice(12), message(time, sp.body))) { out.push({ name: w.name, time }); break; }
    }
  }
  return out;
}
