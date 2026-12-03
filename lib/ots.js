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
