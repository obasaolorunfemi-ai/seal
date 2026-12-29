// The home page: the slider of file kinds, and the live numbers from the service.
const slider = document.querySelector('.slider'), track = slider?.querySelector('.track');
if (track) {
  // one card along every few seconds, round and round; still for people who ask for less motion
  const still = matchMedia('(prefers-reduced-motion: reduce)');
  const step = () => track.firstElementChild.getBoundingClientRect().width + 12;
  let busy = false, paused = still.matches, held = false;
  const slide = (dir) => {
    if (busy || !track.firstElementChild.offsetWidth) return;
    const d = step(), t = still.matches ? 'none' : 'transform .7s cubic-bezier(.6,0,.2,1)';
    busy = true;
    if (dir < 0) { track.prepend(track.lastElementChild); track.style.transition = 'none'; track.style.transform = `translateX(${-d}px)`; void track.offsetWidth; }
    track.style.transition = t; track.style.transform = `translateX(${dir > 0 ? -d : 0}px)`;
    setTimeout(() => { if (dir > 0) track.append(track.firstElementChild); track.style.transition = 'none'; track.style.transform = 'none'; busy = false; }, still.matches ? 0 : 720);
  };
  setInterval(() => { if (!paused && !held && !document.hidden) slide(1); }, 3000);
  document.querySelectorAll('[data-go]').forEach((b) => b.addEventListener('click', () => slide(Number(b.dataset.go))));
  const pause = document.querySelector('[data-pause]');
  const showPause = () => { slider.classList.toggle('still', paused); pause.setAttribute('aria-label', paused ? 'Play' : 'Pause'); pause.querySelector('path').setAttribute('d', paused ? 'M8 5l11 7-11 7Z' : 'M9 6v12M15 6v12'); };
  pause.addEventListener('click', () => { paused = !paused; showPause(); });
  showPause();
  const view = slider.querySelector('.view');
  let x0 = null;
  view.addEventListener('pointerenter', (e) => { if (e.pointerType === 'mouse') held = true; });
  view.addEventListener('pointerleave', () => { held = false; });
  view.addEventListener('pointerdown', (e) => { x0 = e.clientX; });
  view.addEventListener('pointerup', (e) => { if (x0 !== null && Math.abs(e.clientX - x0) > 40) slide(e.clientX < x0 ? 1 : -1); x0 = null; });
}

// the three newest lines of the public log, to show it is there to be read
import { claims, leaves, row } from './rows.js';

(async () => {
  const list = document.getElementById('live-rows'), state = document.getElementById('live-state');
  try {
    const { size } = await leaves(0, 1);
    const newest = size ? (await leaves(Math.max(0, size - 3), 3)).leaves : [];
    for (const leaf of newest.slice().reverse()) { const c = claims(leaf.jws); list.appendChild(row(leaf.index, c.t, c.h)); }
    state.textContent = 'No seals yet.'; state.hidden = !!newest.length;
  } catch { state.textContent = 'The log could not be read just now.'; }
})();
