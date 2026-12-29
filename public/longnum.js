// A long number, shown the way people can read it out: eight groups of eight.
export const groups = (el, hex) => el.replaceChildren(...hex.match(/.{1,8}/g).map((g) => { const s = document.createElement('span'); s.textContent = g; return s; }));
