// Signed checkpoints in the C2SP "signed note" and "tlog checkpoint" formats, so the log can be read by
// the tools that already read Go's checksum database, Sigstore and the transparency log witnesses.
//   <origin>\n<size>\n<base64 root>\n          the checkpoint body
//   \n— <name> <base64(4 byte key hash + signature)>\n   one line per signer ("—" is U+2014, part of the format)
// The key hash is the first 4 bytes of SHA 256(name, 0x0A, 0x01, public key), 0x01 meaning Ed25519.
const enc = new TextEncoder();
const b64 = (u8) => btoa(String.fromCharCode(...u8));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const unhex = (s) => Uint8Array.from(s.match(/../g) || [], (h) => parseInt(h, 16));

export const checkpointBody = (origin, size, rootHex) => `${origin}\n${size}\n${b64(unhex(rootHex))}\n`;

export async function keyHash(name, publicKey32) {
  const input = new Uint8Array([...enc.encode(name), 0x0a, 0x01, ...publicKey32]);
  return new Uint8Array(await crypto.subtle.digest('SHA-256', input)).slice(0, 4);
}

export async function signNote(body, name, publicKey32, privateKey) {
  const sig = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, privateKey, enc.encode(body)));
  const line = new Uint8Array([...(await keyHash(name, publicKey32)), ...sig]);
  return `${body}\n— ${name} ${b64(line)}\n`;
}

// Returns { body, origin, size, root } when the note carries a valid signature from the key, else null.
export async function verifyNote(note, name, publicKey32) {
  const at = note.lastIndexOf('\n\n');
  if (at < 0) return null;
  const body = note.slice(0, at + 1);
  const key = await crypto.subtle.importKey('raw', publicKey32, { name: 'Ed25519' }, false, ['verify']);
  const want = await keyHash(name, publicKey32);
  for (const line of note.slice(at + 2).split('\n')) {
    const m = /^— (\S+) (\S+)$/.exec(line);
    if (!m || m[1] !== name) continue;
    const raw = unb64(m[2]);
    if (raw.length !== 68 || !want.every((b, i) => b === raw[i])) continue;
    if (await crypto.subtle.verify({ name: 'Ed25519' }, key, raw.slice(4), enc.encode(body))) {
      const [origin, size, root] = body.trimEnd().split('\n');
      return { body, origin, size: Number(size), root: [...unb64(root)].map((x) => x.toString(16).padStart(2, '0')).join('') };
    }
  }
  return null;
}
