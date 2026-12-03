# Standards and practices

What Seal adopts, and where each stands. "Done" means it is built and has a test. "You" means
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
| OpenAPI 3.1 | Done | `public/openapi.json`, validated and checked against the routes by a test |
| CycloneDX SBOM | Done | `docs/sbom.cdx.json` |
| WCAG 2.2 AA | Audited with axe-core | `docs/wcag.md`; needs a screen reader pass by a person |
| ISO 32000 (PDF incremental update) | Done | file seals, tested on 4 PDF makers |

## Transparency and time

| Standard | Status | Where |
|---|---|---|
| RFC 6962 / RFC 9162 (Merkle log, inclusion and consistency proofs) | Done | `lib/merkle.js`, `src/log.mjs`; all proofs tested against a reference tree |
| C2SP signed note + tlog checkpoint | Done | `/log/checkpoint`, `lib/note.js` |
| RFC 3161 (time stamps) | Done | three authorities per daily checkpoint (FreeTSA and DigiCert use RSA; Sigstore uses ECDSA only); request is byte identical to OpenSSL's |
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
| OWASP ASVS 4.0.3 | Self assessed, all requirements | `docs/asvs.md`: no requirement is marked not met; ten Level 1 items are partly met. Passkeys are offered, but emailed codes remain the default way in. Not independently verified, no penetration test |
| W3C WebAuthn Level 2 (passkeys) | Done in code | `src/passkeys.mjs`; ES256 and EdDSA (RS256 dropped); user verification required; tested with a software authenticator (`test/passkey.test.mjs`), not yet with real devices |
| Trusted publishing (npm and PyPI, OIDC) | Done in the workflow | `.github/workflows/release.yml`; no publishing token is stored; needs the settings in `docs/supply-chain.md` |
| GitHub Actions pinned to commit hashes, Dependabot cooldown | Done | all workflows; `.github/dependabot.yml` |
| CSA STAR Level 1 (free self assessment) | You | fill in the CAIQ at https://cloudsecurityalliance.org/star |
| NIST SP 800 57 (key management) | Partly | key ids, rotation plan; signing key is a Cloudflare secret, not an HSM |
| SLSA build provenance | Partly | releases are built in GitHub Actions with pinned actions and checksums; npm adds provenance automatically through trusted publishing once the repository is public |
| Daily offsite copy of the transparency log | Done | `.github/workflows/mirror.yml` writes the audited log to the `log-mirror` branch |

## Email, DNS and domain hygiene (you)

- SPF, DKIM and DMARC for the sending domain (Resend gives the records; set DMARC to `p=quarantine` or stricter).
- DNSSEC on extrafemi.com (Cloudflare: DNS, Settings, DNSSEC).
- A CAA record restricting certificate issuance.
- HSTS preload, once every subdomain is HTTPS only.
- Cloudflare: Always Use HTTPS, minimum TLS 1.2.

## ASVS

The full line by line assessment is in `docs/asvs.md` (regenerate with `python3 docs/asvs/assess.py`).
The threat model is in `docs/architecture.md`.
