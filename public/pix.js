// Seal's pictures: <px-icon name="file">, drawn on a canvas, breaking into grains from the right and coming back together.
// A small one sits in the round chip of a row. With class="art" it is the large picture, set on a porcelain disc (site.css).
// name="seal" with state="waiting | real | changed | none" is the checker's picture. With reduced motion everything stays
// whole and still.
(() => {
  // ---------- glyphs, on a 24 unit square ----------
  const rosette = (() => {
    let d = '';
    const n = 12;
    for (let i = 0; i <= n; i++) {
      const a = (i / n) * Math.PI * 2 - Math.PI / 2, m = a - Math.PI / n;
      const x = 12 + 9.2 * Math.cos(a), y = 12 + 9.2 * Math.sin(a);
      d += i ? `Q${12 + 12.2 * Math.cos(m)} ${12 + 12.2 * Math.sin(m)} ${x} ${y}` : `M${x} ${y}`;
    }
    return d + 'Z';
  })();
  const G = {
    seal: rosette + 'M10.8 16.2 6.9 12.3 8.7 10.5 10.8 12.6 15.4 8 17.2 9.8Z',
    file: 'M6 2h8l6 6v12a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2ZM13 4v5h5ZM7.5 12.5h9v2h-9ZM7.5 16.5h6v2h-6Z',
    image: 'M5 3h14a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2ZM8 6.5a2 2 0 1 0 .01 0ZM5 18h14l-4.5-7-3.5 5-2-2.5Z',
    plus: 'M11 16V8.2L7.9 11.3 6.3 9.7 12 4l5.7 5.7-1.6 1.6L13 8.2V16ZM3.5 14h2.4v4h12.2v-4h2.4v4.5a2 2 0 0 1-2 2H5.5a2 2 0 0 1-2-2Z',
    stack: 'M12 2 22 7 12 12 2 7ZM4.6 10.4 12 14l7.4-3.6L22 11.8 12 16.8 2 11.8ZM4.6 15.2 12 18.8l7.4-3.6L22 16.6 12 21.6 2 16.6Z',
    qr: 'M3 3h8v8H3ZM5.5 5.5v3h3v-3ZM13 3h8v8h-8ZM15.5 5.5v3h3v-3ZM3 13h8v8H3ZM5.5 15.5v3h3v-3ZM13 13h3v3h-3ZM18 13h3v3h-3ZM15.5 16h2.5v2.5h-2.5ZM13 18.5h2.5V21H13ZM18 18.5h3V21h-3Z',
    cal: 'M7 2h2.4v2.5h5.2V2H17v2.5h2a2 2 0 0 1 2 2V20a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6.5a2 2 0 0 1 2-2h2ZM5.4 10v9.6h13.2V10ZM7.5 12h4v4h-4Z',
    user: 'M12 3a4.5 4.5 0 1 1-.01 0ZM12 13.5c5 0 8.5 2.8 8.5 6.2V21h-17v-1.3c0-3.4 3.5-6.2 8.5-6.2Z',
    tick: 'M9.6 19 3 12.4l2.8-2.8 3.8 3.8 8.6-8.6L21 7.6Z',
    ask: 'M12 2a7 7 0 0 1 7 7c0 4.6-5.2 4.8-5.2 7.5h-3.6c0-4.8 5.2-5 5.2-7.5a3.4 3.4 0 0 0-6.8 0H5a7 7 0 0 1 7-7ZM12 18.4a2.3 2.3 0 1 1-.01 0Z',
    alert: 'M10 2.5h4L13.2 15h-2.4ZM12 17.3a2.3 2.3 0 1 1-.01 0Z',
    code: 'M8.6 5 10.4 6.8 5.2 12l5.2 5.2L8.6 19l-7-7ZM15.4 5l7 7-7 7-1.8-1.8 5.2-5.2-5.2-5.2Z',
    braces: 'M10 3v2.6H8.8c-.8 0-1.2.4-1.2 1.2v2.6c0 1.2-.6 2.1-1.6 2.6 1 .5 1.6 1.4 1.6 2.6v2.6c0 .8.4 1.2 1.2 1.2H10V21H8.2c-2.2 0-3.4-1.2-3.4-3.4v-2.8c0-.8-.5-1.3-1.8-1.5v-2.6c1.3-.2 1.8-.7 1.8-1.5V6.4C4.8 4.2 6 3 8.2 3ZM14 3h1.8c2.2 0 3.4 1.2 3.4 3.4v2.8c0 .8.5 1.3 1.8 1.5v2.6c-1.3.2-1.8.7-1.8 1.5v2.8c0 2.2-1.2 3.4-3.4 3.4H14v-2.6h1.2c.8 0 1.2-.4 1.2-1.2v-2.6c0-1.2.6-2.1 1.6-2.6-1-.5-1.6-1.4-1.6-2.6V6.8c0-.8-.4-1.2-1.2-1.2H14Z',
    ruler: 'M16.6 2 22 7.4 7.4 22 2 16.6ZM5.0 13.6L6.1 12.5 9.4 15.7 8.3 16.8ZM8.0 10.6L9.2 9.5 11.3 11.6 10.2 12.7ZM11.0 7.6L12.2 6.5 15.4 9.7 14.3 10.8ZM14.0 4.6L15.2 3.5 17.3 5.6 16.2 6.7Z',
    book: 'M2 4h6c2 0 3.2.8 4 2 .8-1.2 2-2 4-2h6v15h-7c-1.4 0-2.4.6-3 1.6-.6-1-1.6-1.6-3-1.6H2ZM4.5 7.5v2h5v-2ZM4.5 11.5v2h5v-2ZM14.5 7.5v2h5v-2ZM14.5 11.5v2h5v-2Z',
    pulse: 'M9 3h2.4l2.8 11.4L16.2 10H22v2.6h-4.1L14.6 21h-2.2L9.8 10.4 8.3 12.6H2V10h4.9Z',
    shield: 'M12 2 20 5v6.5c0 5-3.2 8.6-8 10.5-4.8-1.9-8-5.5-8-10.5V5ZM10.8 15.6l5.8-5.8-1.8-1.8-4 4-1.8-1.8-1.8 1.8Z',
    lock: 'M12 2a5 5 0 0 1 5 5v3h1a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-8a2 2 0 0 1 2-2h1V7a5 5 0 0 1 5-5ZM9.5 10h5V7a2.5 2.5 0 0 0-5 0ZM12 13.6a1.8 1.8 0 0 0-.9 3.4V19h1.8v-2a1.8 1.8 0 0 0-.9-3.4Z',
    para: 'M9.5 3H20v2.6h-2.2V21h-2.6V5.6h-2V21h-2.6v-8H9.5a5 5 0 0 1 0-10Z',
  };
  const STATES = { waiting: 'file', real: 'tick', changed: 'alert', none: 'ask' };

  // ---------- the dissolve ----------
  const PERIOD = 6, HOLD = 3.3, OUT = 1.1, GONE = 0.4, BACK = PERIOD - HOLD - OUT - GONE; // seconds
  const still = matchMedia('(prefers-reduced-motion: reduce)');
  const rnd = (a, b, c = 0) => { const n = Math.sin(a * 127.1 + b * 311.7 + c * 74.7) * 43758.5453; return n - Math.floor(n); };
  const ease = (v) => (v <= 0 ? 0 : v >= 1 ? 1 : v * v * (3 - 2 * v));
  const cache = new Map(), paths = new Map();
  const pathOf = (name) => { if (!paths.has(name)) paths.set(name, new Path2D(G[name])); return paths.get(name); };
  function grains(name, n) {
    const key = name + n;
    if (!cache.has(key)) {
      const c = document.createElement('canvas'); c.width = c.height = n;
      const g = c.getContext('2d', { willReadFrequently: true }); g.scale(n / 24, n / 24); g.fill(pathOf(name), 'evenodd');
      const a = g.getImageData(0, 0, n, n).data, out = [];
      for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) if (a[(y * n + x) * 4 + 3] > 110) out.push({ x: (x * 24) / n, y: (y * 24) / n, a: rnd(x, y, 1), b: rnd(x, y, 2), d: rnd(x, y, 3) });
      cache.set(key, out);
    }
    return cache.get(key);
  }

  const moving = new Set(); // the ones on screen
  let count = 0, running = false;
  const frame = (now) => {
    for (const icon of moving) if (icon.isConnected) icon.draw(now); else moving.delete(icon);
    if (moving.size && !still.matches) requestAnimationFrame(frame); else running = false;
  };
  const start = () => { if (!running && !still.matches) { running = true; requestAnimationFrame(frame); } };
  const watcher = new IntersectionObserver((entries) => entries.forEach((e) => {
    if (e.isIntersecting) { moving.add(e.target); e.target.drawn = ''; e.target.draw(performance.now()); start(); } else moving.delete(e.target);
  }));
  const resized = new ResizeObserver((entries) => entries.forEach((e) => e.target.draw(performance.now())));

  class PxIcon extends HTMLElement {
    static observedAttributes = ['name', 'state'];
    connectedCallback() {
      if (!this.canvas) { this.canvas = document.createElement('canvas'); this.lag = (count++ * 0.47) % HOLD; this.born = performance.now(); }
      this.append(this.canvas);
      if (!this.hasAttribute('aria-label')) this.setAttribute('aria-hidden', 'true'); else this.setAttribute('role', 'img');
      this.drawn = '';
      watcher.observe(this); resized.observe(this);
    }
    disconnectedCallback() { watcher.unobserve(this); resized.unobserve(this); moving.delete(this); }
    attributeChangedCallback() { this.drawn = ''; this.born = performance.now(); if (this.canvas) this.draw(performance.now()); }
    glyph() {
      const name = this.getAttribute('name');
      if (name === 'seal' && this.hasAttribute('state')) return STATES[this.getAttribute('state')] || 'file';
      return G[name] ? name : 'file';
    }
    draw(now) {
      const w = this.clientWidth;
      if (!w) return;
      let k = 0;
      if (!still.matches) {
        const t = ((now - this.born) / 1000 + this.lag) % PERIOD;
        k = t < HOLD ? 0 : t < HOLD + OUT ? (t - HOLD) / OUT : t < HOLD + OUT + GONE ? 1 : 1 - (t - HOLD - OUT - GONE) / BACK;
      }
      const colour = getComputedStyle(this).color, dpr = window.devicePixelRatio || 1, key = w + colour + k.toFixed(3) + dpr;
      if (key === this.drawn) return;
      this.drawn = key;
      const face = this.classList.contains('art') ? w * 0.56 : w; // on a disc the glyph sits inside it
      const size = Math.round(face * 1.6 * dpr), c = this.canvas;
      if (c.width !== size) c.width = c.height = size;
      c.style.width = c.style.height = face * 1.6 + 'px';
      c.style.left = c.style.top = (w - face * 1.6) / 2 + 'px';
      const g = c.getContext('2d'), u = (face / 24) * dpr, pad = face * 0.3 * dpr, name = this.glyph();
      g.setTransform(1, 0, 0, 1, 0, 0); g.clearRect(0, 0, size, size); g.translate(pad, pad); g.scale(u, u); g.fillStyle = colour;
      const front = 24 - ease(k) * 26; // whole to the left of the front, grains to the right of it
      if (front > 0) { g.save(); g.beginPath(); g.rect(-1, -1, front + 1, 26); g.clip(); g.fill(pathOf(name), 'evenodd'); g.restore(); }
      if (k === 0) return;
      const n = face < 36 ? 12 : face < 70 ? 18 : 30, s = 24 / n, reach = face < 70 ? 0.6 : 1;
      for (const p of grains(name, n)) {
        if (p.x < front) continue;
        const e = ease(Math.min(1, ((p.x - front) / 24) * 1.6 + k * 0.25)), r = (s / 2) * (1.08 - e * (0.45 + p.d * 0.3));
        g.globalAlpha = 1 - e * e * (0.35 + p.d * 0.4);
        g.beginPath(); g.arc(p.x + s / 2 + (p.a - 0.2) * e * 7 * reach, p.y + s / 2 + (p.b - 0.6) * e * 6 * reach, r * 1.18, 0, 6.2832); g.fill();
      }
      g.globalAlpha = 1;
    }
  }
  still.addEventListener('change', () => { document.querySelectorAll('px-icon').forEach((i) => { i.drawn = ''; i.draw(performance.now()); }); start(); });
  customElements.define('px-icon', PxIcon);
})();
