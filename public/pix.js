// Seal's pixel pictures: <px-icon name="file">, drawn on a canvas, breaking apart to the right and coming back together.
// A small one sits in the black dot of a pill. With class="art" it is the large picture, three cells to each drawn pixel.
// name="seal" is the document with a seal cut out of it, with state="waiting | real | changed | none".
// name="edge" is the still, broken edge of the "Changed" pill. With reduced motion everything stays whole and still.
(() => {
  const ICONS = {
    file: '1111111000 1000001100 1000001110 1011100010 1000000010 1011111010 1000000010 1011111010 1000000010 1111111110',
    user: '0001111000 0011111100 0011111100 0001111000 0000000000 0011111100 0111111110 1111111111 1111111111 1111111111',
    cal: '0100000010 1111111111 1111111111 1000000001 1011011011 1000000001 1011011011 1000000001 1011011001 1111111111',
    tick: '0000000000 0000000001 0000000011 0000000110 0000001100 1100011000 1110110000 0111100000 0011000000 0000000000',
    code: '0000000000 0010000100 0110001100 1100011110 1000110011 1100011110 0110110100 0010100000 0001000000 0000000000',
    braces: '0011001100 0110000110 0110000110 0110000110 1100000011 1100000011 0110000110 0110000110 0110000110 0011001100',
    stack: '0011111111 0010000001 1111111101 1000000101 1011110101 1000000101 1011110101 1000000111 1011000100 1111111100',
    ruler: '1111111111 1010101011 1010001001 1000000001 1111111111 0000000000 0110110110 0110110110 0000000000 1111111111',
    book: '0000000000 1111001111 1001111001 1011011101 1000000001 1011011101 1000000001 1011011101 1111111111 0000110000',
    ask: '0011111100 0111111110 1110000111 0000000111 0000001110 0000111100 0001110000 0000000000 0001110000 0001110000',
    pulse: '0000100000 0000110000 0000110000 0001010000 1101011011 1111001111 0000001100 0000001100 0000000100 0000000000',
    shield: '1111111111 1111111111 1100000011 1101111011 1101001011 1101111011 0110000110 0111001110 0011111100 0000110000',
    lock: '0001111000 0011001100 0110000110 0110000110 1111111111 1111001111 1110000111 1111001111 1111001111 1111111111',
    para: '0111111111 1111110110 1111110110 1111110110 0111110110 0000110110 0000110110 0000110110 0000110110 0000110110',
    image: '1111111111 1000000001 1000011001 1000011001 1000000001 1001000001 1011100101 1111111111 1111111111 1111111111',
    qr: '1111001111 1001001001 1001001001 1111001111 0000000000 0110110110 0000010000 1111001011 1001000110 1111001011',
    plus: '0000000000 0000110000 0001111000 0011111100 0000110000 0000110000 0000110000 1100110011 1100000011 1111111111',
  };
  const PERIOD = 6, HOLD = 3.3, OUT = 1.1, GONE = 0.4, BACK = PERIOD - HOLD - OUT - GONE; // seconds
  const still = matchMedia('(prefers-reduced-motion: reduce)');
  const rnd = (a, b, c = 0) => { const n = Math.sin(a * 127.1 + b * 311.7 + c * 74.7) * 43758.5453; return n - Math.floor(n); };
  const clamp = (v) => (v < 0 ? 0 : v > 1 ? 1 : v);
  const ease = (v) => v * v * (3 - 2 * v);

  // ---------- the shapes: a view box, how far the canvas reaches past it, and the cells ----------
  const cellsOf = (name) => (ICONS[name] || ICONS.file).split(' ').flatMap((row, y) => [...row].map((c, x) => (c === '1' ? [x, y] : null)).filter(Boolean));

  const small = (name) => ({ box: [0, 0, 10, 10], unit: 1, small: true, cells: cellsOf(name).map(([x, y]) => ({ x: x + 0.06, y: y + 0.06, s: 0.88 })) });

  function large(name, start) {
    const cells = [];
    for (const [gx, gy] of cellsOf(name)) for (let dy = 0; dy < 3; dy++) for (let dx = 0; dx < 3; dx++) {
      const x = gx * 3 + dx, y = gy * 3 + dy, k = Math.max(0, (x - 30 * start) / (30 * (1 - start)));
      let px = x, py = y, s = 0.93;
      if (rnd(x, y) <= k * 0.85) { px = x + rnd(x, y, 1) * k * 11; py = y + (rnd(x, y, 2) - 0.5) * k * 5; s = rnd(x, y, 1) > 0.8 ? 0.28 : 0.55 * (1 - k * 0.4); }
      cells.push({ x: px, y: py, s });
    }
    return { box: [-1, -2, 42, 34], unit: 3, cells };
  }

  function sealedDocument(state) {
    const cells = [];
    for (let y = 1; y < 33; y++) for (let x = 4; x < 29; x++) {
      if (x - y > 20) continue; // the folded corner
      const d = Math.hypot(x - 16, y - 22);
      if (d > 6.2 && d < 8) continue; // the seal's ring
      const ty = x <= 15 ? 22 + (x - 13) : 24 - (x - 15);
      if (x >= 12 && x <= 20 && (y === ty || y === ty + 1)) continue; // the tick
      if ((y === 8 || y === 11) && x > 7 && x < 20) continue; // two lines of text
      const r = rnd(x, y), r2 = rnd(x, y, 1), r3 = rnd(x, y, 2);
      let px = x, py = y, s = 1.04;
      if (state === 'none') {
        if (r > 0.2) { px = x + (r2 - 0.5) * 1.5; py = y + (r3 - 0.5) * 1.5; s = r > 0.82 ? 0.55 : 0; } else { px = x + (r2 - 0.5) * 9; py = y + (r3 - 0.5) * 5; s = 0.3; }
      } else if (state !== 'real') {
        const from = state === 'changed' ? 9 : 19, k = Math.max(0, (x - from) / (29 - from));
        if (r > k * 0.95) s = k > 0 ? 0.84 : 1.04;
        else { px = x + r2 * k * (state === 'changed' ? 15 : 11); py = y + (r3 - 0.5) * k * 5; s = r2 > 0.8 ? 0.25 : 0.55 * (1 - k * 0.4); }
      }
      if (s > 0.02) cells.push({ x: px + (1 - s) / 2, y: py + (1 - s) / 2, s: s * 0.93 });
    }
    return { box: [0, 0, 40, 34], unit: 3, cells };
  }

  function edge() {
    const cells = [];
    for (let x = 0; x < 13; x++) for (let y = 0; y < 9; y++) if (rnd(x, y, 3) > x / 13 + 0.08) cells.push({ x: x * 8, y: y * 8, s: 7 });
    return { box: [0, 0, 110, 72], unit: 1, stretch: true, fixed: true, cells };
  }

  // ---------- one element ----------
  const moving = new Set(); // the ones on screen
  const watcher = new IntersectionObserver((entries) => entries.forEach((e) => {
    if (e.isIntersecting) { moving.add(e.target); e.target.draw(performance.now()); start(); } else moving.delete(e.target);
  }));
  let count = 0, running = false;
  function start() {
    if (running || still.matches) return;
    running = true;
    const frame = (now) => {
      for (const icon of moving) if (icon.isConnected) icon.draw(now); else moving.delete(icon);
      if (moving.size && !still.matches) requestAnimationFrame(frame); else running = false;
    };
    requestAnimationFrame(frame);
  }
  const resized = new ResizeObserver((entries) => entries.forEach((e) => e.target.draw(performance.now())));

  class PxIcon extends HTMLElement {
    static observedAttributes = ['name', 'state', 'start'];
    connectedCallback() {
      if (!this.canvas) { this.canvas = document.createElement('canvas'); this.stagger = (count++ * 0.47) % HOLD; }
      this.append(this.canvas);
      if (!this.hasAttribute('aria-label')) this.setAttribute('aria-hidden', 'true'); else this.setAttribute('role', 'img');
      this.build();
      watcher.observe(this); resized.observe(this);
    }
    disconnectedCallback() { watcher.unobserve(this); resized.unobserve(this); moving.delete(this); }
    attributeChangedCallback() { if (this.canvas) { this.build(); this.draw(performance.now()); } }
    build() {
      const name = this.getAttribute('name');
      const shape = name === 'seal' ? sealedDocument(this.getAttribute('state') || 'waiting')
        : name === 'edge' ? edge()
          : this.classList.contains('art') ? large(name, Number(this.getAttribute('start') || 0.62)) : small(name);
      const xs = shape.cells.map((c) => c.x), left = Math.min(...xs), span = Math.max(...xs) - left || 1;
      for (const c of shape.cells) {
        const a = rnd(c.x, c.y, 1), b = rnd(c.x, c.y, 2), d = rnd(c.x, c.y, 3);
        c.dx = (a - 0.28) * shape.unit * (shape.small ? 4 : 5.5); // mostly drifts to the right
        c.dy = (b - 0.5) * shape.unit * (shape.small ? 3.5 : 4);
        c.end = (shape.small ? 0.5 : 0.22) + d * 0.4; // never fully gone
        c.delay = (1 - (c.x - left) / span) * 0.4 + d * 0.1; // the right edge leaves first
      }
      this.shape = shape; this.born = performance.now(); this.drawn = '';
    }
    // how broken it is now: 0 whole, 1 fully apart. Every picture starts whole.
    amount(now) {
      if (still.matches || this.shape.fixed) return 0;
      const t = ((now - this.born) / 1000 + this.stagger) % PERIOD;
      if (t < HOLD) return 0;
      if (t < HOLD + OUT) return (t - HOLD) / OUT;
      if (t < HOLD + OUT + GONE) return 1;
      return 1 - (t - HOLD - OUT - GONE) / BACK;
    }
    draw(now) {
      const w = this.clientWidth, h = this.clientHeight, shape = this.shape;
      if (!w || !h || !shape) return;
      const k = this.amount(now), dpr = window.devicePixelRatio || 1, colour = getComputedStyle(this).color;
      const key = `${w}x${h}@${dpr}:${k.toFixed(3)}:${colour}`;
      if (key === this.drawn) return;
      this.drawn = key;
      const pad = shape.stretch ? 0 : shape.small ? 0.55 : 0.25;
      const cw = w * (1 + 2 * pad), ch = h * (1 + 2 * pad), canvas = this.canvas;
      if (canvas.width !== Math.round(cw * dpr) || canvas.height !== Math.round(ch * dpr)) { canvas.width = Math.round(cw * dpr); canvas.height = Math.round(ch * dpr); }
      const g = canvas.getContext('2d'), [bx, by, bw, bh] = shape.box;
      const ux = shape.stretch ? w / bw : Math.min(w / bw, h / bh), uy = shape.stretch ? h / bh : ux;
      g.setTransform(dpr, 0, 0, dpr, 0, 0);
      g.clearRect(0, 0, cw, ch);
      g.translate(w * pad + (w - bw * ux) / 2 - bx * ux, h * pad + (h - bh * uy) / 2 - by * uy);
      g.fillStyle = colour;
      for (const c of shape.cells) {
        const e = ease(clamp(k * 1.5 - c.delay)), s = c.s * (1 - e * (1 - c.end));
        g.fillRect((c.x + c.dx * e + (c.s - s) / 2) * ux, (c.y + c.dy * e + (c.s - s) / 2) * uy, s * ux, s * uy);
      }
    }
  }
  still.addEventListener('change', () => { document.querySelectorAll('px-icon').forEach((i) => { i.draw(performance.now()); }); start(); });
  customElements.define('px-icon', PxIcon);
})();
