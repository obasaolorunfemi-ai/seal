# Contributing

Issues and pull requests are welcome. Run `npm test` before you send a change; it needs no network.
`node test/accounts.test.mjs`, `test/worker.test.mjs` and `test/log.test.mjs` run against `npm run dev`.

Changes to the seal format or the log must keep every existing test passing and add one that checks the
new behaviour against an independent implementation where one exists (`jose`, OpenSSL).
