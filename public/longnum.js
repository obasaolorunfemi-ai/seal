// A long number, shown the way people can read it out: eight groups of eight.
export const groups = (el, hex) => el.replaceChildren(...hex.match(/.{1,8}/g).map((g) => { const s = document.createElement('span'); s.textContent = g; return s; }));

// The one number that stands for the whole log (the log's current root), from its checkpoint.
export async function longNumber(el) {
  if (!el) return;
  try {
    const note = await (await fetch('/log/checkpoint', { cache: 'no-store' })).text();
    const hex = [...atob(note.split('\n')[2])].map((c) => c.charCodeAt(0).toString(16).padStart(2, '0')).join('');
    if (hex.length !== 64) throw new Error('not a number');
    groups(el, hex);
  } catch { el.textContent = 'Not available just now'; }
}
