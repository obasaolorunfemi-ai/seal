// The OpenAPI description is valid 3.1 and covers every route the Worker serves.  node test/openapi.test.mjs
import { readFileSync, readdirSync } from 'node:fs';
import { Validator } from '@seriousme/openapi-schema-validator';

let fails = 0;
const ok = (c, m) => { if (!c) { fails++; console.error('FAIL', m); } else console.log('ok  ', m); };
const spec = JSON.parse(readFileSync(new URL('../public/openapi.json', import.meta.url)));
const v = new Validator();
const res = await v.validate(spec);
ok(res.valid, 'the description is valid OpenAPI 3.1' + (res.valid ? '' : ': ' + JSON.stringify(res.errors).slice(0, 300)));

// every literal route in the Worker's source appears in the description
const src = readdirSync(new URL('../src/', import.meta.url)).map((f) => readFileSync(new URL('../src/' + f, import.meta.url), 'utf8')).join('\n');
const routes = new Set([...src.matchAll(/path === '(\/(?:v1|log|\.well-known)[^']*)'/g)].map((m) => m[1]));
const documented = new Set(Object.keys(spec.paths));
const internal = new Set(['/log/daily', '/__dev/mail']);
const missing = [...routes].filter((r) => !documented.has(r) && !internal.has(r) && ![...documented].some((d) => d.replace(/\{[^}]+\}/g, '') === r));
ok(missing.length === 0, 'every route in the Worker is documented' + (missing.length ? ': missing ' + missing.join(', ') : ''));
const startsWith = [...src.matchAll(/path\.startsWith\('(\/v1\/[a-z]+)\/'\)/g)].map((m) => m[1]);
ok(startsWith.every((p) => [...documented].some((d) => d.startsWith(p))), 'every route family is documented');
// every operation says how to authenticate or that it is public, and has a response
let bad = [];
for (const [p, ops] of Object.entries(spec.paths)) for (const [m, o] of Object.entries(ops)) { if (!o.responses || !o.summary) bad.push(m + ' ' + p); if (o.security === undefined && !/^\/(v1\/(lookup|by-hash)|log|\.well-known|badge)/.test(p)) bad.push('no security: ' + p); }
ok(bad.length === 0, 'every operation has a summary and responses, and a security statement unless public' + (bad.length ? ': ' + bad.join(', ') : ''));
if (fails) { console.error(fails + ' failed'); process.exit(1); }
console.log('\nall passed');
