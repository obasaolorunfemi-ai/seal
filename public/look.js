// What a picture looks like, as a 64 character code. A copy that was resized or compressed gives nearly the same code, so a seal can be
// found again after a chat or social app has remade the picture. It is made in the browser; the picture itself is never sent.
// It only describes the broad layout of light and dark: it cannot show that small details, such as a name or an amount, are unchanged.
export const SIDE = 64, FULL = 512;

// gray: SIDE x SIDE brightness values, the whole picture stretched to a square. Gives the code, or null for a picture too plain to tell apart.
export function codeOf(gray) {
  let mean = 0; for (const v of gray) mean += v; mean /= gray.length;
  let spread = 0; for (const v of gray) spread += (v - mean) ** 2;
  if (Math.sqrt(spread / gray.length) < 8) return null;
  const cos = [];
  for (let u = 0; u < 16; u++) { cos[u] = new Float64Array(SIDE); for (let x = 0; x < SIDE; x++) cos[u][x] = Math.cos(((2 * x + 1) * u * Math.PI) / (2 * SIDE)); }
  const half = [];
  for (let y = 0; y < SIDE; y++) { half[y] = new Float64Array(16); for (let u = 0; u < 16; u++) { let s = 0; for (let x = 0; x < SIDE; x++) s += gray[y * SIDE + x] * cos[u][x]; half[y][u] = s; } }
  const c = new Float64Array(256);
  for (let v = 0; v < 16; v++) for (let u = 0; u < 16; u++) { let s = 0; for (let y = 0; y < SIDE; y++) s += half[y][u] * cos[v][y]; c[v * 16 + u] = s; }
  const mid = [...c.subarray(1)].sort((a, b) => a - b)[127];
  let hex = '';
  for (let i = 0; i < 256; i += 4) { let n = 0; for (let j = 0; j < 4; j++) n = (n << 1) | (i + j > 0 && c[i + j] > mid ? 1 : 0); hex += n.toString(16); }
  return hex;
}

// rgba: FULL x FULL pixels. Averaged down here, not by the browser, so every browser gets nearly the same result.
export function grayOf(rgba) {
  const gray = new Float64Array(SIDE * SIDE), k = FULL / SIDE;
  for (let y = 0; y < FULL; y++) for (let x = 0; x < FULL; x++) {
    const i = (y * FULL + x) * 4, a = rgba[i + 3] / 255;
    gray[Math.floor(y / k) * SIDE + Math.floor(x / k)] += ((0.299 * rgba[i] + 0.587 * rgba[i + 1] + 0.114 * rgba[i + 2]) * a + 255 * (1 - a)) / (k * k);
  }
  return gray;
}

// For a picture the browser can open: { h: the code, r: width over height }. Otherwise null.
export async function lookOf(bytes) {
  let pic;
  try { pic = await createImageBitmap(new Blob([bytes]), { imageOrientation: 'from-image' }); } catch { return null; }
  const { width, height } = pic;
  if (width < 64 || height < 64 || width * height > 1e8) { pic.close(); return null; }
  const canvas = document.createElement('canvas'); canvas.width = canvas.height = FULL;
  const g = canvas.getContext('2d', { willReadFrequently: true });
  g.imageSmoothingQuality = 'high';
  g.drawImage(pic, 0, 0, FULL, FULL); pic.close();
  const h = codeOf(grayOf(g.getImageData(0, 0, FULL, FULL).data));
  return h ? { h, r: Number((width / height).toFixed(4)) } : null;
}
