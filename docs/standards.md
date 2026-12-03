# Standards and practices

What Extrafemi Seal adopts, and where each stands. "Done" means it is built and has a test. "You" means
it needs an action in a dashboard that code cannot do.

## Formats and cryptography

| Standard | Status | Where |
|---|---|---|
| FIPS 180 4 (SHA 256) | Done | fingerprints, tree hashes |
| RFC 8032 / RFC 8037 (Ed25519, EdDSA in JOSE) | Done | all signatures; checked against `jose` |
| RFC 7515 (JWS) | Done | a seal is a compact JWS (`test/standards.test.mjs`) |
| RFC 7517 (JWKS) | Done | `/.well-known/jwks.json` |
| RFC 8785 (JCS) | Done | canonical payloads; appendix B ordering tested |
| W3C DID Core, did:web | Done | `/.well-known/did.json` |
| W3C Verifiable Credentials 2.0 + VC JOSE COSE | Done | `/v1/credential` (vc+jwt), checked with `jose` |
| W3C status (revocation) | Partly | signed list at `/v1/revoked`; not yet the Bitstring Status List format |
| ISO 32000 (PDF incremental update) | Done | file seals, tested on 4 PDF makers |

## Transparency and time

| Standard | Status | Where |
|---|---|---|
| RFC 6962 / RFC 9162 (Merkle log, inclusion and consistency proofs) | Done | `lib/merkle.js`, `src/log.mjs`; all proofs tested against a reference tree |
| C2SP signed note + tlog checkpoint | Done | `/log/checkpoint`, `lib/note.js` |
| RFC 3161 (time stamps) | Done | two authorities per daily checkpoint; request is byte identical to OpenSSL's |
| OpenTimestamps (Bitcoin) | Done | daily `.ots`; becomes final after calendar confirmation (`ots upgrade`) |
| Witness cosigning (C2SP tlog-witness, tlog-cosignature) | Done in code | `witness/` Worker, client in `src/witness.mjs`, `lib/cosign.js`; tested against itself, not third party software. Needs independent operators to be worth much (see `witness/README.md`) |
| PAdES document time stamp (ETSI EN 319 142) | Done | `addDocTimeStamp` in `lib/seal.js`; verified by OpenSSL (token and DigiCert chain) on 4 PDF makers; not yet opened in Acrobat |
| C2PA Content Credentials | To do | check PDF support first |

## Security practice

| Standard | Status | Where |
|---|---|---|
| RFC 9116 security.txt | Done | `/.well-known/security.txt`, `/security` |
| Security headers (CSP, HSTS, nosniff, frame deny, referrer, permissions) | Done | `public/_headers` |
| No third party scripts | Done | pdf-lib is served from this site |
| OpenSSF Scorecard workflow, Dependabot, CI | Done in repo | active once the repo is on GitHub |
| OpenSSF Best Practices badge | You | register at https://www.bestpractices.dev and answer the questionnaire |
| OWASP ASVS Level 1 | Partly | see the checklist below; a full pass is still to do |
| CSA STAR Level 1 (free self assessment) | You | fill in the CAIQ at https://cloudsecurityalliance.org/star |
| NIST SP 800 57 (key management) | Partly | key ids, rotation plan; signing key is a Cloudflare secret, not an HSM |
| SLSA build provenance | To do | needs releases built in GitHub Actions |

## Email, DNS and domain hygiene (you)

- SPF, DKIM and DMARC for the sending domain (Resend gives the records; set DMARC to `p=quarantine` or stricter).
- DNSSEC on extrafemi.com (Cloudflare: DNS, Settings, DNSSEC).
- A CAA record restricting certificate issuance.
- HSTS preload, once every subdomain is HTTPS only.
- Cloudflare: Always Use HTTPS, minimum TLS 1.2.

## ASVS Level 1 checklist (summary)

| Area | Status |
|---|---|
| V2 Authentication: emailed one time codes, 5 tries, 10 minutes, rate limited, no passwords stored | Done |
| V3 Sessions: signed HttpOnly Secure SameSite=Lax cookie, 30 days, server side expiry check | Done |
| V4 Access control: every account route checks the session and filters by account id | Done, tested |
| V5 Input validation: JSON bodies, fixed patterns for ids, hashes, domains; titles stripped | Done |
| V7 Errors and logging: errors do not leak internals; Cloudflare observability on | Partly |
| V8 Data protection: files never uploaded, only fingerprints; email stored once, masked in public records | Done |
| V9 Communications: HTTPS, HSTS | Done |
| V10 Malicious code / V13 API: no third party scripts; CORS only on public GET routes | Done |
| V12 Files: files are not received | Not applicable |
| V14 Configuration: secrets in Worker secrets, none in the repo, `.dev.vars` ignored | Done |
