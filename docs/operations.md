# Operations

## Is it up?

- `GET /v1/status` (and the page at `/status`): database, signing keys, sign in email setup, log size and latest
  checkpoint, daily anchors (time stamps, Bitcoin proof pending or confirmed, witness cosignatures).
- `.github/workflows/status.yml` calls it every 30 minutes from GitHub. If it is not ok the run fails and GitHub emails
  everyone watching the repository (Watch, Custom, Actions). This needs no Cloudflare scheduled job.
- In the Cloudflare dashboard, add Notifications for: Workers error rate, D1 usage, and the account's usage limits.
  Check them on the first of each month.

## Capacity on the free plan

Measured with `node scripts/capacity.mjs` (run the Worker with `DEBUG_METRICS=1`). D1 counts every index entry as a row
written. A seal writes 10 to 14 rows, so the 100,000 rows written a day limit allows 7,000 to 10,000 seals a day. A batch
seal writes about 12 rows whatever it holds, so batches are the way to seal volume. Checking writes nothing, so the
100,000 requests a day limit comes first, around 100,000 checks a day.

Each account may seal 20 times a day (`USER_DAILY_LIMIT`), so 7,000 seals is 350 busy accounts. When you near the
limit: raise nothing, move to the Workers Paid plan (5 US dollars a month, with far higher D1 and CPU limits), or lower
`USER_DAILY_LIMIT`. Batches are capped at 256 items (`BATCH_MAX`) because free Workers get 10 ms of CPU a request; on
a paid plan raise it.

The CPU limit: signing, hashing and the Merkle work use the platform's native crypto. Locally a seal takes about 6 ms and
a 200 item batch about 10 ms of wall time, which includes the database. Check Cloudflare's own CPU graph in the first week.

## Backups and the log

- D1 keeps point in time history (Time Travel) for 30 days on the free plan; restore with `wrangler d1 time-travel`.
- The log is public: `GET /log/leaves` pages through every sealed record, and `node bin/seal.mjs audit --out leaves.ndjson`
  downloads all of it and checks every signature and the Merkle root against the signed checkpoints. Keep a copy of the
  export somewhere else (a private repository or cloud storage) every month.
- Bitcoin proofs upgrade by themselves a few hours after each daily checkpoint (`/log/daily/<day>` shows `pending` or
  `bitcoin`). If one stays pending for more than a day, run `ots upgrade` on the downloaded `.ots` file.

## When a signing key may be exposed

See `docs/keys.md`: set `notAfter` on the key, deploy, rotate, and publish what happened.
