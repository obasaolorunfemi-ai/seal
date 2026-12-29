// Carries one chosen file from a page to the checking page. It stays inside this browser: nothing is sent anywhere.
const open = () => new Promise((ok, no) => {
  const r = indexedDB.open('seal-handoff', 1);
  r.onupgradeneeded = () => r.result.createObjectStore('files');
  r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error);
});
async function run(change) {
  const db = await open();
  try {
    return await new Promise((ok, no) => {
      const tx = db.transaction('files', 'readwrite'), req = change(tx.objectStore('files'));
      tx.oncomplete = () => ok(req.result); tx.onerror = tx.onabort = () => no(tx.error);
    });
  } finally { db.close(); }
}
export const giveFile = (file) => run((s) => s.put(file, 'next'));
// read once, then forgotten
export async function takeFile() {
  try {
    const file = await run((s) => s.get('next'));
    await run((s) => s.delete('next'));
    return file || null;
  } catch { return null; }
}
