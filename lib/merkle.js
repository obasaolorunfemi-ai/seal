// Merkle tree hashing as in Certificate Transparency (RFC 6962, restated in RFC 9162), and the two
// proofs a reader needs: that an entry is in the tree, and that a later tree only added to an
// earlier one. Nothing here needs a server: a checker with the entry, the proof and a signed root
// can verify. The log keeps every complete subtree hash (levels), so a proof costs log2(n) lookups.

const enc = new TextEncoder();
const hex = (b) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
const unhex = (s) => Uint8Array.from(s.match(/../g) || [], (h) => parseInt(h, 16));
const sha = async (...parts) => {
  const n = parts.reduce((a, p) => a + p.length, 0);
  const all = new Uint8Array(n); let o = 0;
  for (const p of parts) { all.set(p, o); o += p.length; }
  return new Uint8Array(await crypto.subtle.digest('SHA-256', all));
};

export const emptyRoot = async () => hex(await sha(new Uint8Array(0)));
export async function leafHash(data) { return hex(await sha(Uint8Array.of(0), typeof data === 'string' ? enc.encode(data) : data)); }
export async function nodeHash(l, r) { return hex(await sha(Uint8Array.of(1), unhex(l), unhex(r))); }

const largestPow2Below = (n) => { let k = 1; while (k * 2 < n) k *= 2; return k; };
const isPow2 = (n) => n > 0 && (n & (n - 1)) === 0;

// Hash of the leaves in [a, b), built from the stored complete subtrees. getNode(level, index) returns a hash.
export async function rangeHash(a, b, getNode, cache) {
  const n = b - a;
  if (n === 1) return getNode(0, a);
  if (isPow2(n) && a % n === 0) return getNode(Math.log2(n), a / n);
  const key = a + ':' + b;
  if (cache && cache.has(key)) return cache.get(key);
  const k = largestPow2Below(n);
  const h = await nodeHash(await rangeHash(a, a + k, getNode, cache), await rangeHash(a + k, b, getNode, cache));
  if (cache) cache.set(key, h);
  return h;
}

// RFC 9162 2.1.3.1: the audit path for leaf m in a tree of n leaves.
export async function inclusionPath(m, n, getNode, cache) {
  const path = [];
  const go = async (m, a, b) => {
    const size = b - a;
    if (size <= 1) return;
    const k = largestPow2Below(size);
    if (m < k) { await go(m, a, a + k); path.push(await rangeHash(a + k, b, getNode, cache)); }
    else { await go(m - k, a + k, b); path.push(await rangeHash(a, a + k, getNode, cache)); }
  };
  await go(m, 0, n);
  return path;
}

// RFC 9162 2.1.4.1: the proof that the tree of m leaves is a prefix of the tree of n leaves.
export async function consistencyPath(m, n, getNode) {
  if (m === 0 || m > n) throw new Error('bad sizes');
  if (m === n) return [];
  const go = async (m, a, b, complete) => {
    const size = b - a;
    if (m === size) return complete ? [] : [await rangeHash(a, b, getNode)];
    const k = largestPow2Below(size);
    if (m <= k) return [...(await go(m, a, a + k, complete)), await rangeHash(a + k, b, getNode)];
    return [...(await go(m - k, a + k, b, false)), await rangeHash(a, a + k, getNode)];
  };
  return go(m, 0, n, true);
}

// RFC 9162 2.1.3.2: check an audit path against a root.
export async function verifyInclusion(leaf, index, size, path, root) {
  if (index >= size) return false;
  let fn = index, sn = size - 1, r = leaf;
  for (const p of path) {
    if (sn === 0) return false;
    if ((fn & 1) === 1 || fn === sn) {
      r = await nodeHash(p, r);
      if ((fn & 1) === 0) { while ((fn & 1) === 0 && fn !== 0) { fn >>= 1; sn >>= 1; } }
    } else r = await nodeHash(r, p);
    fn >>= 1; sn >>= 1;
  }
  return sn === 0 && r === root;
}

// RFC 9162 2.1.4.2: check a consistency proof between two roots.
export async function verifyConsistency(size1, size2, path, root1, root2) {
  if (size1 > size2 || size1 === 0) return false;
  if (size1 === size2) return path.length === 0 && root1 === root2;
  const proof = isPow2(size1) ? [root1, ...path] : path.slice();
  if (!proof.length) return false;
  let fn = size1 - 1, sn = size2 - 1;
  while ((fn & 1) === 1) { fn >>= 1; sn >>= 1; }
  let fr = proof[0], sr = proof[0];
  for (const c of proof.slice(1)) {
    if (sn === 0) return false;
    if ((fn & 1) === 1 || fn === sn) {
      fr = await nodeHash(c, fr); sr = await nodeHash(c, sr);
      while ((fn & 1) === 0 && fn !== 0) { fn >>= 1; sn >>= 1; }
    } else sr = await nodeHash(sr, c);
    fn >>= 1; sn >>= 1;
  }
  return sn === 0 && fr === root1 && sr === root2;
}

// The new complete subtrees formed by appending leaf number n (0 based). `getNode` reads stored nodes.
export async function appendNodes(n, leaf, getNode) {
  const out = [{ level: 0, index: n, hash: leaf }];
  let level = 0, i = n, cur = leaf;
  while ((i & 1) === 1) {
    const left = await getNode(level, i - 1);
    cur = await nodeHash(left, cur);
    level += 1; i >>= 1;
    out.push({ level, index: i, hash: cur });
  }
  return out;
}

// An in memory node store, for tests and for readers who rebuild a tree.
export function memoryTree() {
  const nodes = new Map();
  let size = 0;
  const getNode = async (l, i) => nodes.get(l + ':' + i);
  return {
    getNode,
    get size() { return size; },
    async append(leaf) { for (const x of await appendNodes(size, leaf, getNode)) nodes.set(x.level + ':' + x.index, x.hash); size += 1; },
    root: (n = size) => (n === 0 ? emptyRoot() : rangeHash(0, n, getNode)),
  };
}
