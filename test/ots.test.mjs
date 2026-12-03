// OpenTimestamps parsing and upgrading, against real proofs from the OpenTimestamps project.  node test/ots.test.mjs
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { parseOts, serializeOts, summarize, upgrade, buildOts } from '../lib/ots.js';

let fails = 0;
const ok = (c, m) => { if (!c) { fails++; console.error('FAIL', m); } else console.log('ok  ', m); };
const dir = new URL('./fixtures/ots/', import.meta.url).pathname;
const load = (f) => new Uint8Array(readFileSync(dir + f));
const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

for (const f of ['hello-world.txt.ots', 'two-calendars.txt.ots', 'incomplete.txt.ots', 'merkle1.txt.ots']) {
  const bytes = load(f);
  ok(same(serializeOts(parseOts(bytes)), bytes), `${f}: reading and writing gives back the same bytes`);
  const txt = f.replace(/\.ots$/, '');
  ok(createHash('sha256').update(readFileSync(dir + txt)).digest('hex') === (await summarize(bytes)).digest, `${f}: the digest is the SHA 256 of ${txt}`);
}
let s = await summarize(load('hello-world.txt.ots'));
ok(s.bitcoin.length >= 1 && s.bitcoin.every((h) => h > 100000) && s.pending.length === 0, `a confirmed proof reports its Bitcoin block (${s.bitcoin.join(', ')})`);
s = await summarize(load('incomplete.txt.ots'));
ok(s.pending.length >= 1 && s.pending[0].startsWith('https://') && s.bitcoin.length === 0, `a pending proof names its calendar (${s.pending[0]})`);
s = await summarize(load('two-calendars.txt.ots'));
ok(s.pending.length + s.bitcoin.length >= 2, 'a proof with several branches reports all of them');

// our own submission format
const mine = buildOts(new Uint8Array(32).fill(7), Uint8Array.from([0xf0, 1, 0xaa, 0x08, 0x00, 0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e, 5, 4, 0x78, 0x2e, 0x63, 0x6f]));
ok(!!parseOts(mine) && (await summarize(mine)).pending.length === 1, 'the .ots files we make parse as pending proofs');

// upgrading: a calendar that has the answer, one that does not
const incomplete = load('incomplete.txt.ots');
const bitcoinAnswer = Uint8Array.from([0x00, 0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01, 0x03, 0xd1, 0x84, 0x0c]);   // a Bitcoin attestation at some height
let asked = [];
let r = await upgrade(incomplete, async (url) => { asked.push(url); return { ok: true, arrayBuffer: async () => bitcoinAnswer.buffer.slice(0) }; });
ok(r.upgraded >= 1 && r.pending.length < (await summarize(incomplete)).pending.length + 1 && r.bitcoin.length >= 1, 'a ready calendar answer is spliced in and the proof becomes a Bitcoin proof');
ok(asked.every((u) => /^https:\/\/.+\/timestamp\/[0-9a-f]+$/.test(u)), 'each calendar is asked for the commitment by its hex digest');
ok(same(serializeOts(parseOts(r.bytes)), r.bytes), 'the upgraded file is itself well formed');
r = await upgrade(incomplete, async () => ({ ok: false, status: 404 }));
ok(r.upgraded === 0 && same(r.bytes, incomplete), 'a calendar that is not ready leaves the file unchanged');
r = await upgrade(incomplete, async () => { throw new Error('down'); });
ok(r.upgraded === 0 && same(r.bytes, incomplete), 'a calendar that is down leaves the file unchanged');
let threw = false; try { parseOts(Uint8Array.from([1, 2, 3])); } catch { threw = true; }
ok(threw, 'junk is refused');

if (fails) { console.error(fails + ' failed'); process.exit(1); }
console.log('\nall passed');
