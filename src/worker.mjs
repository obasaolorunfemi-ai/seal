// The Seal Worker: an open registry of seals. Anyone with an account can seal a file (its
// fingerprint is made in their browser; the file never arrives), and anyone can check one.
// Products (Fieldstone, Whetstone, Inkstone, SignSecure, TouchStone, KeyStone, Wakafire Studio) seal documents they produce with a product key.
//
//   People:    POST /v1/auth/request | /v1/auth/verify | /v1/auth/logout, GET /v1/me
//              POST /v1/seal {h, title?}, GET /v1/mine, POST /v1/revoke {id}
//              GET|POST /v1/domains, /v1/domains/add | /check | /remove
//   Products:  POST /v1/sign {id, h}  Authorization: Bearer <product key>
//              POST /v1/network {ip, c?}  same key; returns a keyed hash of the network, keeps nothing
//   Public:    GET /v1/lookup?p=&id=   GET /v1/by-hash?h=   GET /.well-known/seal-keys.json   POST /v1/report {id, reason}
//   Passkeys:  GET /v1/passkeys, POST /v1/passkey/register/options | register/verify | login/options | login/verify | remove
//   Operator:  POST /v1/admin/revoke {p, id, reason}  Authorization: Bearer <ADMIN_KEY>
import { keysDocument } from './maintenance.mjs';
import { json, CORS, JSON_H, logEvent } from './http.mjs';
import { countingDB } from './metrics.mjs';
import { handleAuth } from './accounts.mjs';
import { productSign, productNetwork, userSeal, reserveId, batchSeal, exportData, mine, revoke, lookup, byHash, publicRecord, logSearch, logActivity } from './seals.mjs';
import { handleDomains } from './domains.mjs';
import { timestamp } from './timestamp.mjs';
import { handleKeys, handleWebhooks } from './apikeys.mjs';
import { handlePasskeys } from './passkeys.mjs';
import { report, adminRevoke } from './abuse.mjs';
import { jwks, didDocument, securityTxt, credential, revoked, logRoutes, badge, status } from './standards.mjs';
import { alike } from './alike.mjs';

async function handle(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';
    globalThis.__SEAL_ENV = env;
    globalThis.__ctx = ctx;

    // Local testing only: with MAIL_MOCK=1 codes are kept instead of emailed. Never set on the deployed Worker.
    if (path === '/__dev/mail' && env.MAIL_MOCK === '1') return Response.json(globalThis.__mail || []);

    if (request.method === 'OPTIONS' && path.startsWith('/v1/')) return new Response(null, { status: 204, headers: { ...CORS, 'Access-Control-Allow-Methods': 'GET, OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type' } });
    if (path === '/.well-known/jwks.json') return jwks();
    if (path === '/.well-known/did.json') return didDocument();
    if (path === '/.well-known/security.txt') return securityTxt();
    if (path === '/v1/credential' && request.method === 'GET') return credential(url, env);
    if (path === '/v1/revoked' && request.method === 'GET') return revoked(env);
    if (path === '/log/checkpoint' || path === '/log/key' || path === '/log/leaves' || path.startsWith('/log/daily') || path === '/log/witnesses' || path === '/v1/log/proof' || path === '/v1/log/consistency') return logRoutes(request, env, url, path, ctx);
    if (path === '/.well-known/seal-keys.json') return new Response(keysDocument(), { status: 200, headers: { ...JSON_H, ...CORS, 'Cache-Control': 'public, max-age=3600' } });

    if (path === '/v1/lookup' && request.method === 'GET') return lookup(url, env);
    if (path === '/v1/by-hash' && request.method === 'GET') return byHash(url, env);
    if (path === '/v1/log/search' && request.method === 'GET') return logSearch(url, env);
    if (path === '/v1/log/activity' && request.method === 'GET') return logActivity(env);
    if (path === '/v1/like' && request.method === 'POST') return alike(request, env, publicRecord);
    if (path === '/v1/sign' && request.method === 'POST') return productSign(request, env);
    if (path === '/v1/network' && request.method === 'POST') return productNetwork(request, env);
    if (path === '/v1/seal' && request.method === 'POST') return userSeal(request, env);
    if (path === '/v1/timestamp' && request.method === 'POST') return timestamp(request, env);
    if (path === '/v1/seal/reserve' && request.method === 'POST') return reserveId(request, env);
    if (path === '/v1/status' && request.method === 'GET') return status(env);
    if (path === '/v1/batch' && request.method === 'POST') return batchSeal(request, env);
    { const bm = /^\/badge\/([A-Za-z0-9:_.-]{3,80})\.svg$/.exec(path); if (bm && request.method === 'GET') return badge(env, bm[1]); }
    if (path === '/v1/keys' || path.startsWith('/v1/keys/')) return handleKeys(request, env, path);
    if (path === '/v1/webhooks' || path.startsWith('/v1/webhooks/')) return handleWebhooks(request, env, path);
    if (path === '/v1/mine' && request.method === 'GET') return mine(request, env);
    if (path === '/v1/export' && request.method === 'GET') return exportData(request, env);
    if (path === '/v1/revoke' && request.method === 'POST') return revoke(request, env);
    if (path === '/v1/report' && request.method === 'POST') return report(request, env);
    if (path === '/v1/admin/revoke' && request.method === 'POST') return adminRevoke(request, env);
    if (path === '/v1/passkeys' || path.startsWith('/v1/passkey/')) return handlePasskeys(request, env, path);
    if (path === '/v1/me' || path.startsWith('/v1/auth/') || path === '/v1/account/delete') return handleAuth(request, env, path);
    if (path === '/v1/domains' || path.startsWith('/v1/domains/')) return handleDomains(request, env, path);
    if (path.startsWith('/v1/')) return json(404, { error: 'Not found.' });

    // a seal's own page: /v/<id> shows what the registry knows
    if (/^\/v\/[A-Za-z0-9:_.-]{3,80}$/.test(path)) return env.ASSETS.fetch(new Request(new URL('/app', url.origin), request));
    return env.ASSETS.fetch(request);
}

export default {
  async fetch(request, env, ctx) {
    try {
      if (env.DEBUG_METRICS === '1') {
        const box = { written: 0, read: 0, queries: 0, unmetered: 0 }, t0 = performance.now();
        const res = await handle(request, { ...env, DB: countingDB(env.DB, box) }, ctx);
        const out = new Response(res.body, res);
        out.headers.set('X-D1-Rows-Written', String(box.written)); out.headers.set('X-D1-Rows-Read', String(box.read));
        out.headers.set('X-D1-Queries', String(box.queries)); out.headers.set('X-D1-Unmetered', String(box.unmetered));
        out.headers.set('Server-Timing', `app;dur=${(performance.now() - t0).toFixed(1)}`);
        return out;
      }
      return await handle(request, env, ctx);
    }
    catch (e) {
      logEvent('error', { path: new URL(request.url).pathname, msg: String(e && e.message).slice(0, 200) });
      return json(500, { error: 'Something went wrong. Try again in a moment.' });
    }
  },
};
