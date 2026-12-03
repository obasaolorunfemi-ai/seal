# Seal log witness

A transparency log is only as trustworthy as the people checking it. A **witness** is an independent
party that makes sure a log only ever grows: it remembers the last checkpoint it signed, and will
cosign a new one only if the log's own signature is valid and the new tree contains the old one.
Anyone who trusts the witness no longer has to trust the log operator not to show different logs to
different people.

This is a small Cloudflare Worker that implements the C2SP `tlog-witness` protocol and the
`tlog-cosignature/v1` signature. It follows any logs you list, not only Extrafemi Seal's.

## Run one

```
cd witness
node keygen.mjs                              # prints WITNESS_PRIVATE_KEY and WITNESS_PUBLIC_KEY
npx wrangler d1 create seal-witness          # put the id in wrangler.jsonc
npx wrangler secret put WITNESS_PRIVATE_KEY  # paste the private key
# edit wrangler.jsonc: WITNESS_NAME (your domain), WITNESS_PUBLIC_KEY, LOGS
npx wrangler deploy
```

`LOGS` is a comma separated list of `origin|log key name|log public key (raw 32 bytes, base64)`. For
Extrafemi Seal: `seal.extrafemi.com/log|seal.extrafemi.com|lvOOBXcwN/2annLVBeEZAvFZcwQNNUztUa4S10Dwbgs=`.

Then tell the log operator your witness name, URL and public key. Extrafemi Seal asks witnesses listed in
its `WITNESSES` setting to cosign each daily checkpoint, and publishes the list at `/log/witnesses`.

## Why independence matters

A witness run by the same people as the log adds little. The value comes from witnesses run by other
organisations, ideally in other places: a university, a newsroom, another company. If you can run one,
please do, and send us the name, URL and key.

## Checking

`node bin/seal.mjs checkpoint` verifies the log's signature on a day's checkpoint and every witness
cosignature, and lists the RFC 3161 and OpenTimestamps anchors. Pin the witness keys you trust rather
than reading them from the log's own `/log/witnesses`.

## Protocol notes

Written from the C2SP specifications. It has been tested against the log in this repository and against
itself, not against third party witness software; please report any interoperability problem.
