// A seal, digitized: a porcelain rosette with a raised tick, scanned into blocks and back again.
(() => {
  const c = document.getElementById('form');
  if (!c) return;
  const gl = c.getContext('webgl', { premultipliedAlpha: true, antialias: true });
  const fallback = () => { c.style.borderRadius = '50%'; c.style.transform = 'scale(.7)'; c.style.background = 'radial-gradient(circle at 34% 30%, #fff 0 22%, #f4cfdc 52%, #b81f45 100%)'; };
  if (!gl) return fallback();

  // one definition of the seal's shape and colours, shared by the smooth and the digital versions
  const shape = `
float edge(float a){ return 1.0 + 0.055 * cos(a * 16.0); }
float seg(vec2 p, vec2 a, vec2 b){ vec2 pa = p - a, ba = b - a; return length(pa - ba * clamp(dot(pa, ba) / dot(ba, ba), 0.0, 1.0)); }
float tickD(vec2 p){ return min(seg(p, vec2(-0.29, 0.01), vec2(-0.08, -0.21)), seg(p, vec2(-0.08, -0.21), vec2(0.31, 0.22))) - 0.092; }
float ringD(vec2 p){ return abs(length(p) - 0.66) - 0.042; }
float beadD(vec2 p){ float a = atan(p.y, p.x + 0.00001), step = 6.28318 / 36.0; float n = floor(a / step + 0.5) * step; return length(p - 0.83 * vec2(cos(n), sin(n))) - 0.034; }
float raised(float d, float soft){ return 1.0 - smoothstep(-soft, soft * 0.4, d); }
float height(vec2 p){
  float in_ = edge(atan(p.y, p.x + 0.00001)) - length(p);
  float h = 0.02 + 0.10 * sqrt(clamp(in_ / 0.10, 0.0, 1.0));
  return h + 0.075 * raised(ringD(p), 0.03) + 0.13 * raised(tickD(p), 0.035) + 0.05 * raised(beadD(p), 0.025);
}
vec3 paint(vec2 p){
  vec3 col = vec3(0.945, 0.915, 0.93);
  col = mix(col, vec3(0.95, 0.80, 0.86), 1.0 - smoothstep(0.60, 0.625, length(p)));
  col = mix(col, vec3(0.90, 0.42, 0.60), 1.0 - smoothstep(-0.008, 0.008, min(ringD(p), beadD(p))));
  return mix(col, vec3(0.72, 0.08, 0.24), 1.0 - smoothstep(-0.008, 0.008, tickD(p)));
}`;
  const common = `precision highp float;
uniform float time, yaw, pitch, scan;
vec3 turn(vec3 p){
  float cy = cos(yaw), sy = sin(yaw), cx = cos(pitch), sx = sin(pitch);
  p = vec3(cy * p.x + sy * p.z, p.y, -sy * p.x + cy * p.z);
  return vec3(p.x, cx * p.y - sx * p.z, sx * p.y + cx * p.z);
}
vec4 project(vec3 q){ q *= 0.94; float w = 4.2 - q.z; return vec4(q.x * 3.35, q.y * 3.35, -q.z * 0.5 * w, w); }
`;
  const light = `
vec3 lit(vec3 base, vec3 n, vec3 at){
  vec3 L = normalize(vec3(-0.55, 0.7, 0.62)), F = normalize(vec3(0.8, -0.15, 0.4));
  vec3 col = base * (0.52 + 0.52 * clamp(dot(n, L) * 0.6 + 0.4, 0.0, 1.0));
  col += base * vec3(0.08, 0.10, 0.16) * clamp(dot(n, F), 0.0, 1.0);
  vec3 R = reflect(normalize(at - vec3(0.0, 0.0, 4.2)), n);
  col += vec3(pow(clamp(dot(R, L), 0.0, 1.0), 30.0) * 0.5);
  return min(col, vec3(1.0));
}`;

  const make = (vs, fs) => {
    const p = gl.createProgram();
    for (const [type, src] of [[gl.VERTEX_SHADER, vs], [gl.FRAGMENT_SHADER, fs]]) {
      const s = gl.createShader(type); gl.shaderSource(s, src); gl.compileShader(s);
      if (!gl.getShaderParameter(s, gl.COMPILE_STATUS)) console.error(gl.getShaderInfoLog(s));
      gl.attachShader(p, s);
    }
    gl.linkProgram(p);
    return gl.getProgramParameter(p, gl.LINK_STATUS) ? p : null;
  };

  // the solid seal: face and edge wall, shown to the right of the scan line
  const solid = make(common + shape + `
attribute vec3 a; varying vec3 local, at; varying vec2 wall;
void main(){
  float e = edge(a.y), r = a.x * e;
  vec2 xy = r * vec2(cos(a.y), sin(a.y));
  float top = height(xy);
  vec3 p = vec3(xy, a.z < 0.5 ? top : mix(-0.10, top, 2.0 - a.z));
  wall = a.z < 0.5 ? vec2(0.0) : normalize(vec2(cos(a.y), sin(a.y)) + 0.88 * sin(a.y * 16.0) * vec2(-sin(a.y), cos(a.y)));
  local = p; at = turn(p); gl_Position = project(at);
}`, common + shape + light + `
varying vec3 local, at; varying vec2 wall;
void main(){
  if (local.x < scan) discard;
  vec3 n;
  if (dot(wall, wall) > 0.2) n = vec3(normalize(wall), 0.0);
  else {
    vec2 e = vec2(0.006, 0.0);
    n = normalize(vec3(height(local.xy - e.xy) - height(local.xy + e.xy), height(local.xy - e.yx) - height(local.xy + e.yx), 2.0 * e.x));
  }
  gl_FragColor = vec4(lit(paint(local.xy), turn(n), at), 1.0);
}`);

  // the digital seal: a column of light and colour per cell, which drops into place behind the scan line
  const blocks = make(common + shape + `
attribute vec3 corner, normal, cell; varying vec3 col, n, at;
void main(){
  float size = ${(2.16 / 50).toFixed(5)}, seed = cell.z;
  float age = scan - cell.x - 0.10 * seed, k = clamp(age / 0.34, 0.0, 1.0);
  float grow = step(0.001, k) * (0.35 + 0.65 * k);
  float fly = (1.0 - k) * (1.0 - k);
  float pop = max(0.0, sin(time * 1.1 + seed * 90.0) - 0.965) * 4.0;
  float top = height(cell.xy);
  vec3 p = vec3(cell.xy + corner.xy * size * 0.84 * grow, mix(-0.10, top, corner.z * grow + (1.0 - grow)));
  p.z += fly * (0.25 + 0.55 * seed) + pop * 0.12;
  p.xy += fly * 0.22 * vec2(fract(seed * 13.7) - 0.5, fract(seed * 7.3) - 0.5);
  col = paint(cell.xy);
  if (col.g > 0.75 && fract(seed * 31.0) > 0.90) col = vec3(0.72, 0.84, 0.94);
  col = mix(col, vec3(0.72, 0.08, 0.24), fly * 0.8);
  n = turn(normal); at = turn(p);
  gl_Position = k > 0.0 ? project(at) : vec4(2.0, 2.0, 2.0, 1.0);
}`, common + light + `
varying vec3 col, n, at;
void main(){ gl_FragColor = vec4(lit(col, normalize(n), at), 1.0); }`);

  // the scan line itself
  const beam = make(common + `
attribute vec2 v; varying float across;
void main(){ across = v.x; gl_Position = project(turn(vec3(scan - 0.05 + v.x * 0.07, v.y * 1.16, 0.34))); }`,
    `precision highp float; uniform float glow; varying float across;
void main(){ float a = (exp(-across * across * 90.0) + 0.22 * exp(-across * across * 5.0)) * glow; gl_FragColor = vec4(vec3(0.82, 0.13, 0.34) * a, a); }`);
  if (!solid || !blocks || !beam) return fallback();

  const buffer = (data) => { const b = gl.createBuffer(); gl.bindBuffer(gl.ARRAY_BUFFER, b); gl.bufferData(gl.ARRAY_BUFFER, data, gl.STATIC_DRAW); return b; };

  // solid geometry: radius (0..1 of the outline), angle, and which part (0 face, 1 wall top, 2 wall foot)
  const R = 80, A = 320, tri = [];
  const quad = (p, q, r, s) => tri.push(...p, ...q, ...r, ...r, ...q, ...s);
  for (let j = 0; j < A; j++) {
    const a0 = j / A * 2 * Math.PI, a1 = (j + 1) / A * 2 * Math.PI;
    for (let i = 0; i < R; i++) quad([i / R, a0, 0], [(i + 1) / R, a0, 0], [i / R, a1, 0], [(i + 1) / R, a1, 0]);
    quad([1, a0, 1], [1, a0, 2], [1, a1, 1], [1, a1, 2]);
  }
  const solidData = buffer(new Float32Array(tri)), solidCount = tri.length / 3;

  // one box (five faces; the back is never seen) repeated for every cell inside the outline
  const faces = [
    [[0, 0, 1], [[-.5, -.5, 1], [.5, -.5, 1], [-.5, .5, 1], [.5, .5, 1]]],
    [[1, 0, 0], [[.5, -.5, 0], [.5, .5, 0], [.5, -.5, 1], [.5, .5, 1]]],
    [[-1, 0, 0], [[-.5, .5, 0], [-.5, -.5, 0], [-.5, .5, 1], [-.5, -.5, 1]]],
    [[0, 1, 0], [[.5, .5, 0], [-.5, .5, 0], [.5, .5, 1], [-.5, .5, 1]]],
    [[0, -1, 0], [[-.5, -.5, 0], [.5, -.5, 0], [-.5, -.5, 1], [.5, -.5, 1]]],
  ];
  const box = [];
  for (const [n, [p, q, r, s]] of faces) for (const v of [p, q, r, r, q, s]) box.push([...v, ...n]);
  const cells = [], G = 50, step = 2.16 / G;
  let rnd = 7;
  for (let y = 0; y < G; y++) for (let x = 0; x < G; x++) {
    const cx = -1.08 + (x + .5) * step, cy = -1.08 + (y + .5) * step;
    rnd = (rnd * 16807) % 2147483647;
    if (Math.hypot(cx, cy) < 1 + .055 * Math.cos(Math.atan2(cy, cx) * 16) - step * .3) cells.push([cx, cy, rnd / 2147483647]);
  }
  const blockArr = new Float32Array(cells.length * box.length * 9);
  let k = 0;
  for (const cell of cells) for (const v of box) { blockArr.set(v, k); blockArr.set(cell, k + 6); k += 9; }
  const blockData = buffer(blockArr), blockCount = cells.length * box.length;
  const beamData = buffer(new Float32Array([-1, -1, 1, -1, -1, 1, -1, 1, 1, -1, 1, 1]));

  const use = (prog, data, layout, stride, u) => {
    gl.useProgram(prog);
    for (let i = 0; i < 4; i++) gl.disableVertexAttribArray(i);
    gl.bindBuffer(gl.ARRAY_BUFFER, data);
    for (const [name, size, offset] of layout) {
      const loc = gl.getAttribLocation(prog, name); if (loc < 0) continue;
      gl.enableVertexAttribArray(loc); gl.vertexAttribPointer(loc, size, gl.FLOAT, false, stride * 4, offset * 4);
    }
    for (const [name, value] of Object.entries(u)) gl.uniform1f(gl.getUniformLocation(prog, name), value);
  };

  // eleven seconds: whole, scanned left to right, held as blocks, restored
  const ease = (x) => x * x * (3 - 2 * x);
  const scanAt = (t) => {
    const u = (t + 2.5) % 11, lo = -1.2, hi = 1.6;
    if (u < 1.2) return [lo, 0];
    if (u < 4.4) return [lo + (hi - lo) * ease((u - 1.2) / 3.2), 1];
    if (u < 8.4) return [hi, 0];
    return [hi - (hi - lo) * ease((u - 8.4) / 2.6), 1];
  };

  const still = matchMedia('(prefers-reduced-motion: reduce)');
  let on = true, last = 0;
  const draw = (now) => {
    const size = Math.min(1280, Math.round(c.clientWidth * Math.min(devicePixelRatio || 1, 2)));
    if (!size) return;
    if (c.width !== size) { c.width = c.height = size; }
    const t = now / 1000, quiet = still.matches;
    const [scan, moving] = quiet ? [0.05, 1] : scanAt(t);
    const u = { time: quiet ? 0 : t, yaw: quiet ? -0.32 : 0.42 * Math.sin(t * 0.5 - 0.9), pitch: -0.2 + (quiet ? 0 : 0.07 * Math.sin(t * 0.33)), scan };
    gl.viewport(0, 0, size, size);
    gl.clearColor(0, 0, 0, 0); gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT);
    gl.enable(gl.DEPTH_TEST); gl.disable(gl.BLEND); gl.depthMask(true);
    use(solid, solidData, [['a', 3, 0]], 3, u); gl.drawArrays(gl.TRIANGLES, 0, solidCount);
    use(blocks, blockData, [['corner', 3, 0], ['normal', 3, 3], ['cell', 3, 6]], 9, u); gl.drawArrays(gl.TRIANGLES, 0, blockCount);
    if (moving && scan > -1.12 && scan < 1.18) {
      gl.enable(gl.BLEND); gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA); gl.depthMask(false);
      use(beam, beamData, [['v', 2, 0]], 2, { ...u, glow: 0.85 }); gl.drawArrays(gl.TRIANGLES, 0, 6);
      gl.depthMask(true);
    }
  };
  const loop = (now) => { if (on && !still.matches && now - last > 30) { last = now; draw(now); } requestAnimationFrame(loop); };
  new IntersectionObserver(([e]) => { on = e.isIntersecting; if (on) draw(performance.now()); }).observe(c);
  addEventListener('resize', () => draw(performance.now()));
  draw(performance.now()); requestAnimationFrame(loop);
})();
