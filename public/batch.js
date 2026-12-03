// Batch seals: one seal over many items. The seal's fingerprint is the root of a Merkle tree (RFC 9162) whose
// leaves are the items' SHA 256 fingerprints, so one signature, one log entry and one registry row cover
// thousands of readings, records or files, and each item keeps its own proof (a "receipt") that it was in the batch.
//   leaf = SHA 256(0x00 || the item's 32 byte fingerprint)
import { memoryTree, leafHash, inclusionPath, verifyInclusion } from './merkle.js';
import { sealFromJws, verifyJws, parseJws } from './seal.js';

const unhex = (h) => Uint8Array.from(h.match(/../g), (x) => parseInt(x, 16));

// Builds the tree. items: array of 64 character hex fingerprints. Returns { root, receipts: [{ index, h, path }] }.
export async function buildBatch(items) {
  const tree = memoryTree();
  for (const h of items) await tree.append(await leafHash(unhex(h)));
  const root = await tree.root();
  const receipts = [];
  const cache = new Map();   // shared across items: each subtree is hashed once, so a batch costs about 2n hashes
  for (let i = 0; i < items.length; i++) receipts.push({ index: i, h: items[i], path: await inclusionPath(i, items.length, tree.getNode, cache) });
  return { root, receipts };
}

// A receipt is { seal: <jws>, index, size, h, path: [hex...] }. Checks it against the published keys, offline.
// Returns { ok, reason?, seal? }.
export async function verifyBatchReceipt(receipt, keys) {
  try {
    const seal = sealFromJws(receipt.seal);
    if (seal.k !== 'batch' || seal.n !== receipt.size) return { ok: false, reason: 'This seal is not a batch of that size.' };
    const key = keys.find((k) => k.kid === seal.kid);
    if (!key) return { ok: false, reason: 'Unknown key.' };
    if (!(await verifyJws(receipt.seal, key.jwk))) return { ok: false, reason: 'The seal signature is not valid.' };
    const included = await verifyInclusion(await leafHash(unhex(receipt.h)), receipt.index, receipt.size, receipt.path, seal.h);
    return included ? { ok: true, seal } : { ok: false, reason: 'This item is not in the sealed batch.', seal };
  } catch { return { ok: false, reason: 'This receipt could not be read.' }; }
}
export { parseJws };
