// The D1 tables. Created on first use. The seals table began as the products' registry, so the
// columns added for people's seals are added to it if they are missing.
let ready;
export function init(db) {
  if (ready) return ready;
  ready = (async () => {
    await db.batch([
      db.prepare('CREATE TABLE IF NOT EXISTS seals (p TEXT NOT NULL, id TEXT NOT NULL, h TEXT NOT NULL, t TEXT NOT NULL, kid TEXT NOT NULL, sig TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (p, id))'),
      db.prepare('CREATE TABLE IF NOT EXISTS usage (day TEXT NOT NULL, p TEXT NOT NULL, n INTEGER NOT NULL, PRIMARY KEY (day, p))'),
      db.prepare('CREATE TABLE IF NOT EXISTS accounts (id TEXT PRIMARY KEY, email TEXT NOT NULL, created TEXT NOT NULL)'),
      db.prepare('CREATE TABLE IF NOT EXISTS codes (k TEXT PRIMARY KEY, h TEXT NOT NULL, exp INTEGER NOT NULL, tries INTEGER NOT NULL DEFAULT 0)'),
      db.prepare('CREATE TABLE IF NOT EXISTS rate (k TEXT PRIMARY KEY, n INTEGER NOT NULL, exp INTEGER NOT NULL)'),
      db.prepare('CREATE TABLE IF NOT EXISTS log (idx INTEGER PRIMARY KEY, leaf TEXT NOT NULL)'),
      db.prepare('CREATE TABLE IF NOT EXISTS nodes (level INTEGER NOT NULL, idx INTEGER NOT NULL, hash TEXT NOT NULL, PRIMARY KEY (level, idx))'),
      db.prepare('CREATE TABLE IF NOT EXISTS checkpoints (day TEXT PRIMARY KEY, size INTEGER NOT NULL, root TEXT NOT NULL, note TEXT NOT NULL, anchors TEXT NOT NULL DEFAULT \'{}\')'),
      db.prepare('CREATE TABLE IF NOT EXISTS witness_state (url TEXT PRIMARY KEY, size INTEGER NOT NULL)'),
      db.prepare('CREATE TABLE IF NOT EXISTS api_keys (id TEXT PRIMARY KEY, acct TEXT NOT NULL, hash TEXT NOT NULL UNIQUE, label TEXT NOT NULL, created TEXT NOT NULL, last_used TEXT, revoked INTEGER NOT NULL DEFAULT 0)'),
      db.prepare('CREATE TABLE IF NOT EXISTS webhooks (id TEXT PRIMARY KEY, acct TEXT NOT NULL, url TEXT NOT NULL, events TEXT NOT NULL, created TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1)'),
      db.prepare('CREATE TABLE IF NOT EXISTS webhook_deliveries (wh TEXT NOT NULL, type TEXT NOT NULL, status INTEGER NOT NULL, t TEXT NOT NULL)'),
      db.prepare('CREATE TABLE IF NOT EXISTS reserved (id TEXT PRIMARY KEY, acct TEXT NOT NULL, exp INTEGER NOT NULL)'),
      db.prepare('CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)'),
      db.prepare('CREATE TABLE IF NOT EXISTS alerts (id INTEGER PRIMARY KEY AUTOINCREMENT, t TEXT NOT NULL, ts INTEGER NOT NULL, kind TEXT NOT NULL, who TEXT NOT NULL)'),
      db.prepare('CREATE TABLE IF NOT EXISTS reports (id INTEGER PRIMARY KEY AUTOINCREMENT, p TEXT NOT NULL, sid TEXT NOT NULL, reason TEXT NOT NULL, contact TEXT NOT NULL, t TEXT NOT NULL)'),
      db.prepare('CREATE TABLE IF NOT EXISTS passkeys (id TEXT PRIMARY KEY, acct TEXT NOT NULL, pub TEXT NOT NULL, counter INTEGER NOT NULL DEFAULT 0, label TEXT NOT NULL, created TEXT NOT NULL, last_used TEXT)'),
      db.prepare('CREATE TABLE IF NOT EXISTS wa_challenges (c TEXT PRIMARY KEY, purpose TEXT NOT NULL, acct TEXT NOT NULL, exp INTEGER NOT NULL)'),
      db.prepare('CREATE TABLE IF NOT EXISTS looks (id TEXT PRIMARY KEY, acct TEXT NOT NULL, look TEXT NOT NULL, r REAL NOT NULL)'),
      db.prepare('CREATE TABLE IF NOT EXISTS look_bands (band INTEGER NOT NULL, val TEXT NOT NULL, id TEXT NOT NULL)'),
      db.prepare('CREATE TABLE IF NOT EXISTS domains (acct TEXT NOT NULL, domain TEXT NOT NULL, token TEXT NOT NULL, verified TEXT, PRIMARY KEY (acct, domain))'),
    ]);
    for (const col of ["v INTEGER NOT NULL DEFAULT 1", "by TEXT NOT NULL DEFAULT ''", "k TEXT NOT NULL DEFAULT 'payload'", "title TEXT NOT NULL DEFAULT ''", "acct TEXT NOT NULL DEFAULT ''", "jws TEXT NOT NULL DEFAULT ''", "log_idx INTEGER NOT NULL DEFAULT -1", "n INTEGER NOT NULL DEFAULT 0"]) {
      try { await db.prepare(`ALTER TABLE seals ADD COLUMN ${col}`).run(); } catch { /* already there */ }
    }
    // earlier versions stored the full address: keep only the partly hidden form
    try { await db.prepare("UPDATE accounts SET email = substr(email, 1, 1) || '***' || substr(email, instr(email, '@')) WHERE email NOT LIKE '%***@%'").run(); } catch { /* table not there yet */ }
    try { await db.prepare("ALTER TABLE seals ADD COLUMN pq TEXT NOT NULL DEFAULT ''").run(); } catch { /* already there */ }
    try { await db.prepare("ALTER TABLE checkpoints ADD COLUMN pq TEXT NOT NULL DEFAULT ''").run(); } catch { /* already there */ }
    try { await db.prepare('ALTER TABLE accounts ADD COLUMN epoch INTEGER NOT NULL DEFAULT 0').run(); } catch { /* already there */ }
    try { await db.prepare("ALTER TABLE checkpoints ADD COLUMN cosigs TEXT NOT NULL DEFAULT ''").run(); } catch { /* already there */ }
    await db.batch([
      db.prepare('CREATE INDEX IF NOT EXISTS seals_h ON seals (h)'),
      db.prepare('CREATE INDEX IF NOT EXISTS seals_t ON seals (t)'),
      db.prepare('CREATE INDEX IF NOT EXISTS look_bands_v ON look_bands (band, val)'),
      db.prepare('CREATE INDEX IF NOT EXISTS seals_acct ON seals (acct, t)'),
      db.prepare('CREATE INDEX IF NOT EXISTS api_keys_acct ON api_keys (acct)'),
      db.prepare('CREATE INDEX IF NOT EXISTS seals_logidx ON seals (log_idx)'),
      db.prepare('CREATE INDEX IF NOT EXISTS webhooks_acct ON webhooks (acct)'),
      db.prepare('CREATE INDEX IF NOT EXISTS passkeys_acct ON passkeys (acct)'),
      db.prepare('CREATE INDEX IF NOT EXISTS alerts_ts ON alerts (ts)'),
    ]);
  })();
  return ready;
}
