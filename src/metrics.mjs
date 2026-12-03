// Development only (DEBUG_METRICS=1): counts the D1 rows each request writes and reads, and how long it takes, and
// reports them in response headers. Used by scripts/capacity.mjs to check what a seal costs against Cloudflare's
// free plan limits. Never set on the deployed Worker.
export function countingDB(db, box) {
  const wrap = (st) => new Proxy(st, {
    get(t, p) {
      if (p === '__raw') return t;
      if (p === 'bind') return (...a) => wrap(t.bind(...a));
      if (['run', 'all', 'raw'].includes(p)) return async (...a) => { const r = await t[p](...a); const m = r && r.meta; if (m) { box.written += m.rows_written || 0; box.read += m.rows_read || 0; } box.queries += 1; return r; };
      if (p === 'first') return async (...a) => { box.queries += 1; box.unmetered += 1; return t.first(...a); };
      const v = t[p]; return typeof v === 'function' ? v.bind(t) : v;
    },
  });
  return new Proxy(db, {
    get(t, p) {
      if (p === 'prepare') return (sql) => wrap(t.prepare(sql));
      if (p === 'batch') return async (stmts) => { const res = await t.batch(stmts.map((s) => s.__raw || s)); for (const r of res) { const m = r && r.meta; if (m) { box.written += m.rows_written || 0; box.read += m.rows_read || 0; } } box.queries += stmts.length; return res; };
      const v = t[p]; return typeof v === 'function' ? v.bind(t) : v;
    },
  });
}
