# Architecture, trust boundaries and threats

## Parts

- **Browser** (the page at `/`): reads files, makes fingerprints, stamps and embeds seals, holds nothing secret except the sign in cookie.
- **Worker** `seal` (Cloudflare): the API, the registry, the transparency log, the signing keys (as Worker secrets).
- **D1** database: accounts (partly hidden address only), seals, log nodes, checkpoints, API key hashes, webhooks, counters.
- **Witness Worker** (separate, may be run by someone else): cosigns checkpoints.
- **Outside services:** Resend (sign in email), DigiCert and FreeTSA (RFC 3161), OpenTimestamps calendars, Cloudflare DNS over HTTPS (domain checks), webhook receivers chosen by account holders.
- **Products** (Fieldstone, Whetstone, Inkstone, SignSecure, TouchStone): call the Worker with a product key to seal what they produce.

## Data flows and trust boundaries

1. **Browser to Worker (untrusted to trusted).** HTTPS only. Writes need a JSON body; browser writes also need a same site Origin and the cookie; developer writes use a bearer API key. Everything is validated in the Worker.
2. **Worker to D1 (trusted).** Parameterised statements only. Counters are single statement upserts.
3. **Worker to outside services (trusted to untrusted).** Only digests, a sign in code (to Resend), and webhook bodies leave. Upstream addresses are fixed except webhooks, which must be public https hosts on port 443 (no IP addresses, no `.local`).
4. **Products to Worker.** Bearer product key; the seal names the product the key belongs to; one product cannot seal as another.
5. **Anyone to the public log and registry.** Read only. Public by design: ids, fingerprints, times, partly hidden addresses, titles.

Files never cross boundary 1. Only fingerprints do.

## What an attacker wants, and what stops them (STRIDE)

| Threat | Example | Control |
|---|---|---|
| Spoofing a sealer | Seal a file "as" someone | Seals name a partly hidden email proved by an emailed code; domains proved by DNS; products by keys. Withdrawal and the log make misuse visible |
| Spoofing the service | A fake seal site | The seal is verifiable offline with published keys (JWKS, DID, repository); clients can pin keys |
| Tampering with a document | Edit a sealed PDF | The seal covers the file's bytes (or a hash tree of items); verification recomputes |
| Tampering with history | Backdate or delete a seal | Append only Merkle log; signed checkpoints; daily anchors at two timestamp authorities and Bitcoin; witnesses |
| Repudiation | "I never sealed that" | The seal is signed by us and logged; account events are logged (hashed account ids) |
| Information disclosure | Read someone's account | Every query filters by the account id taken from the signed cookie or key; tested; API answers are `no-store` |
| Information disclosure | Learn an email address | Only a partly hidden form is stored or shown; the full address is in the cookie only |
| Denial of service | Flood sealing or sign in | Per account and per address limits in D1; body limits; batch size limit; Cloudflare in front |
| Elevation of privilege | Use an API key as a login | Keys can only seal; they cannot reach account, key, webhook or domain routes (tested) |
| Key compromise | Signing key leaks | Separate seal and log keys; `notAfter` withdrawal; rotation procedure; public log shows what was signed when |
| SSRF | Webhook to an internal address | https, port 443, public host names only; Workers cannot reach private networks |
| Session theft | Copy the cookie | `__Host-`, HttpOnly, Secure, SameSite; sign out invalidates every session; step up for sensitive actions |
| Supply chain | Malicious dependency | No runtime npm dependencies in the Worker; pdf-lib and the QR library are vendored and listed in the SBOM; Dependabot |

## Not covered

- A sealer's email account being compromised (anyone who controls it can seal as that address). Domain verification and withdrawal limit the damage.
- Contents of sealed files being true or lawful (see the Terms).
- Passkeys or other phishing resistant sign in (planned).
