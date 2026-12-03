// OpenTimestamps: ask public calendar servers to commit a digest into a Bitcoin transaction. A calendar
// answers at once with a "pending" proof; once the transaction is confirmed (a few hours) anyone can
// upgrade it with the official `ots` client and verify it against the Bitcoin chain, trusting no one.
// The file we keep is a standard .ots file: header, the SHA 256 digest, then the calendar's answer.
export const CALENDARS = ['https://alice.btc.calendar.opentimestamps.org', 'https://bob.btc.calendar.opentimestamps.org'];
const MAGIC = [0x00, 0x4f, 0x70, 0x65, 0x6e, 0x54, 0x69, 0x6d, 0x65, 0x73, 0x74, 0x61, 0x6d, 0x70, 0x73, 0x00, 0x00, 0x50, 0x72, 0x6f, 0x6f, 0x66, 0x00, 0xbf, 0x89, 0xe2, 0xe8, 0x84, 0xe8, 0x92, 0x94];

export const buildOts = (digest32, calendarAnswer) => Uint8Array.from([...MAGIC, 0x01, 0x08, ...digest32, ...calendarAnswer]);

export async function submit(digest32, fetchFn = fetch, calendars = CALENDARS) {
  for (const base of calendars) {
    try {
      const r = await fetchFn(base + '/digest', { method: 'POST', body: digest32, headers: { Accept: 'application/vnd.opentimestamps.v1', 'Content-Type': 'application/x-www-form-urlencoded' }, signal: AbortSignal.timeout(8000) });
      if (r.ok) return { calendar: base, ots: buildOts(digest32, new Uint8Array(await r.arrayBuffer())) };
    } catch { /* try the next calendar */ }
  }
  return null;
}


// ---- reading, summarising and upgrading .ots files ----
// A pending proof says "this commitment was sent to calendar X, ask X later". Once Bitcoin has confirmed the
// calendar's transaction (a few hours), asking X returns the rest of the path to a Bitcoin block header. upgrade()
// does that: it splices the calendar's answer into the file, so the proof can be checked against Bitcoin alone.
const PENDING = '83dfe30d2ef90c8e', BITCOIN = '0588960d73d71901';
const hex = (u) => [...u].map((x) => x.toString(16).padStart(2, '0')).join('');

class Reader {
  constructor(b) { this.b = b; this.i = 0; }
  byte() { if (this.i >= this.b.length) throw new Error('short'); return this.b[this.i++]; }
  bytes(n) { if (this.i + n > this.b.length) throw new Error('short'); const o = this.b.subarray(this.i, this.i + n); this.i += n; return o; }
  varuint() { let v = 0, s = 0; for (;;) { const x = this.byte(); v += (x & 0x7f) * 2 ** s; if (!(x & 0x80)) return v; s += 7; } }
  varbytes() { return this.bytes(this.varuint()); }
}
const writeVaruint = (n) => { const o = []; while (n >= 0x80) { o.push((n & 0x7f) | 0x80); n = Math.floor(n / 128); } o.push(n); return o; };

// A timestamp is a list of edges. An edge is a leaf (an attestation) or an operation followed by a timestamp.
function readTimestamp(r) {
  const edges = [];
  for (;;) {
    let tag = r.byte(), more = false;
    if (tag === 0xff) { more = true; tag = r.byte(); }
    if (tag === 0x00) edges.push({ att: hex(r.bytes(8)), payload: r.varbytes() });
    else {
      const edge = { op: tag };
      if (tag === 0xf0 || tag === 0xf1) edge.arg = r.varbytes();
      else if (![0x02, 0x03, 0x08, 0x67, 0xf2, 0xf3].includes(tag)) throw new Error('unknown operation');
      edge.next = readTimestamp(r);
      edges.push(edge);
    }
    if (!more) return edges;
  }
}
function writeTimestamp(edges, out) {
  edges.forEach((e, i) => {
    if (i < edges.length - 1) out.push(0xff);
    if (e.att !== undefined) { out.push(0x00, ...Uint8Array.from(e.att.match(/../g), (h) => parseInt(h, 16)), ...writeVaruint(e.payload.length), ...e.payload); }
    else { out.push(e.op); if (e.arg) out.push(...writeVaruint(e.arg.length), ...e.arg); writeTimestamp(e.next, out); }
  });
}

export function parseOts(bytes) {
  for (let i = 0; i < MAGIC.length; i++) if (bytes[i] !== MAGIC[i]) throw new Error('Not an OpenTimestamps file.');
  const r = new Reader(bytes); r.i = MAGIC.length;
  if (r.varuint() !== 1) throw new Error('Unknown OpenTimestamps version.');
  const op = r.byte();
  const len = { 0x02: 20, 0x03: 20, 0x08: 32, 0x67: 32 }[op];
  if (!len) throw new Error('Unknown digest type.');
  return { digestOp: op, digest: r.bytes(len), tree: readTimestamp(r) };
}
export function serializeOts(p) {
  const out = [...MAGIC, ...writeVaruint(1), p.digestOp, ...p.digest];
  writeTimestamp(p.tree, out);
  return Uint8Array.from(out);
}

async function apply(op, arg, msg) {
  if (op === 0xf0) return Uint8Array.from([...msg, ...arg]);
  if (op === 0xf1) return Uint8Array.from([...arg, ...msg]);
  if (op === 0x08) return new Uint8Array(await crypto.subtle.digest('SHA-256', msg));
  return null;   // sha1, ripemd160, keccak: not needed for calendar paths
}

// Visits every attestation with the message (commitment) it attests: cb({ edges, index, att, payload, msg }).
async function walk(edges, msg, cb) {
  for (let i = 0; i < edges.length; i++) {
    const e = edges[i];
    if (e.att !== undefined) await cb({ edges, index: i, att: e.att, payload: e.payload, msg });
    else { const m = msg ? await apply(e.op, e.arg, msg) : null; await walk(e.next, m, cb); }
  }
}
const readUri = (payload) => { try { const r = new Reader(payload); return new TextDecoder().decode(r.varbytes()); } catch { return null; } };
const readHeight = (payload) => { try { return new Reader(payload).varuint(); } catch { return null; } };

// { pending: [calendar uri], bitcoin: [block height] }
export async function summarize(bytes) {
  const p = parseOts(bytes), pending = [], bitcoin = [];
  await walk(p.tree, p.digest, async (l) => { if (l.att === PENDING) pending.push(readUri(l.payload)); else if (l.att === BITCOIN) bitcoin.push(readHeight(l.payload)); });
  return { digest: hex(p.digest), pending, bitcoin };
}

// Asks each pending calendar for its completed path. Returns { bytes, upgraded, pending, bitcoin }; bytes is unchanged
// when nothing was ready.
export async function upgrade(bytes, fetchFn = fetch) {
  const p = parseOts(bytes);
  const jobs = [];
  await walk(p.tree, p.digest, async (l) => { if (l.att === PENDING && l.msg) jobs.push(l); });
  let upgraded = 0;
  for (const j of jobs.reverse()) {   // last first, so earlier indexes stay valid when an edge is replaced by several
    const uri = readUri(j.payload);
    if (!uri || !/^https:\/\/[a-z0-9.-]+(\/|$)/i.test(uri)) continue;
    try {
      const r = await fetchFn(`${uri.replace(/\/$/, '')}/timestamp/${hex(j.msg)}`, { headers: { Accept: 'application/vnd.opentimestamps.v1' }, signal: AbortSignal.timeout(8000) });
      if (!r.ok) continue;
      const edges = readTimestamp(new Reader(new Uint8Array(await r.arrayBuffer())));
      j.edges.splice(j.index, 1, ...edges);
      upgraded += 1;
    } catch { /* not ready, or the calendar is down: try again later */ }
  }
  const out = upgraded ? serializeOts(p) : bytes;
  const s = await summarize(out);
  return { bytes: out, upgraded, pending: s.pending, bitcoin: s.bitcoin };
}
