#!/usr/bin/env python3
"""Builds docs/asvs.md from the OWASP ASVS 4.0.3 requirement list and our verdicts.
   python3 docs/asvs/assess.py
The requirement text is OWASP ASVS 4.0.3, CC BY SA 4.0 (https://github.com/OWASP/ASVS). The verdicts are ours."""
import csv, collections, re, os
here = os.path.dirname(os.path.abspath(__file__))
rows = list(csv.DictReader(open(os.path.join(here, 'ASVS-4.0.3-en.csv'), encoding='utf-8-sig')))

PASS, PART, NOT, NA = 'Met', 'Partly', 'Not met', 'Not applicable'
V = {}
def put(ids, status, note=''):
    for i in ids.split():
        V[i] = (status, note)
def rng(prefix, a, b): return ' '.join(f'{prefix}.{n}' for n in range(a, b + 1))

# ---- V1 architecture
put('V1.1.1', PART, 'CONTRIBUTING.md, CI, tests on every change, Dependabot, Scorecard. No written SDLC document or sign off step.')
put('V1.1.2', PART, 'A threat model is in docs/architecture.md (Dec 2026). It is not repeated for each change.')
put('V1.1.3', PART, 'Security constraints live in tests (access control, limits, headers), not in written user stories.')
put('V1.1.4', PASS, 'docs/architecture.md lists components, trust boundaries and data flows.')
put('V1.1.5', PASS, 'docs/architecture.md covers the connected services: Cloudflare, Resend, two time stamp authorities, OpenTimestamps, DNS over HTTPS, webhooks.')
put('V1.1.6', PASS, 'One module each for sessions and codes (accounts.mjs), headers and body limits (http.mjs), API keys (apikeys.mjs), keys (keys.mjs).')
put('V1.1.7', PART, 'CONTRIBUTING.md and docs/ cover the rules; there is no separate secure coding checklist.')
put('V1.2.1', NA, 'A Worker runs in a Cloudflare isolate; there are no operating system accounts to manage.')
put('V1.2.2', PASS, 'Worker to D1 uses a Cloudflare binding; products authenticate with bearer keys; the witness is called over https and checks signatures.')
put('V1.2.3', PART, 'People sign in one way (emailed code). Machines use API keys or product keys, a separate, deliberate mechanism.')
put('V1.2.4', PASS, 'Every human route goes through userFrom, every developer route through actor; same limits and checks.')
put('V1.4.1', PASS, 'Access control is enforced in the Worker, never in the page.')
put('V1.4.4', PASS, 'userFrom, actor and productFor are the only ways in, and every handler calls one first.')
put('V1.4.5', PASS, 'Each query is filtered by the account id (resource level), and routes check what a credential may do (feature level).')
put('V1.5.1', PASS, 'Formats are specified in /spec and docs/architecture.md; data is JSON, hex, JWS.')
put('V1.5.2', PASS, 'No object serialization with untrusted clients; JSON only, and seals are signed.')
put('V1.5.3', PASS, 'All validation is in the Worker.')
put('V1.5.4', PASS, 'The page writes text with textContent; the Worker builds JSON with JSON.stringify and escapes the SVG badge.')
put('V1.6.1', PASS, 'docs/keys.md is the key policy: purposes, rotation, withdrawal.')
put('V1.6.2', PART, 'Keys are Cloudflare Worker secrets, imported as non extractable keys. There is no hardware vault.')
put('V1.6.3', PASS, 'Keys can be replaced (rotation, AUTH_SECRET_PREV). Nothing is encrypted with them, so nothing needs re encrypting.')
put('V1.6.4', PASS, 'No client side secrets. API keys are shown once and stored hashed.')
put('V1.7.1', PASS, 'Security events are one JSON line each (logEvent).')
put('V1.7.2', PART, 'Cloudflare Workers Logs hold them remotely. Alerting is by Cloudflare Notifications and the status monitor, not a SIEM.')
put('V1.8.1 V1.8.2', PART, 'The privacy page and docs/architecture.md list what is stored and why; there is no formal classification scheme.')
put('V1.9.1', PASS, 'TLS on every connection the Worker makes or accepts, except the DigiCert time stamp request (see V9.2.2).')
put('V1.9.2', PASS, 'Upstreams are fixed https hosts verified by the platform, apart from the time stamp request, whose answer is a signed token.')
put('V1.10.1', PART, 'GitHub with history. Change tickets and required reviews are not enforced; enable branch protection.')
put('V1.11.1', PASS, 'docs/architecture.md describes each component.')
put('V1.11.2', PASS, 'Authentication, sessions and access control share no unsynchronised state; counters are atomic upserts.')
put('V1.11.3', PART, 'Race prone steps are atomic or retried (log append retries on conflict; reserved ids are single use by a unique key). No formal analysis.')
put('V1.12.2', NA, 'The service stores no uploaded files.')
put('V1.14.1', PASS, 'One Worker with one D1 binding; the witness is a separate Worker; Cloudflare isolates them.')
put('V1.14.2', NA, 'No binaries are deployed to remote devices.')
put('V1.14.3', PART, 'Dependabot and npm audit flag old components; CI does not yet fail on them. Three high findings remain in the development tools (wrangler, ws), not in shipped code.')
put('V1.14.4', PART, 'Deploys are by wrangler from the repository; CI runs the tests but does not deploy.')
put('V1.14.5', PASS, 'Workers run in isolates; there is no shared host.')
put('V1.14.6', PASS, 'No browser plugins or deprecated client technology.')

# ---- V2 authentication
put(rng('V2.1', 1, 12), NA, 'There are no passwords. People sign in with a code sent to their email.')
put('V2.2.1', PASS, 'Codes: 5 tries, 10 minutes, limits per address (5 an hour) and per network address (20 an hour); verification 60 an hour per address. Tested.')
put('V2.2.2', PART, 'Emailed codes are the default way in, and email is a weak authenticator. Passkeys (WebAuthn) are offered, and once an account has one the actions that could do lasting harm (API keys, webhooks, closing the account, changing passkeys) need a passkey session, so the weak method cannot do them. Recovery by email remains.')
put('V2.2.3', PART, 'An email is sent when a passkey or an API key is added, or a passkey removed, when the session carries the full address (a session made by emailed code). A passkey session holds only the partly hidden address, so it cannot send one. There is no notice for a sign in from a new place.')
put('V2.2.4 V2.2.6 V2.2.7', PART, 'Passkeys are phishing and replay resistant and require the person to verify with a fingerprint, face or PIN, but the emailed code path remains available as the way in and for recovery.')
put('V2.2.5', NA, 'The sign in service and the application are one service, so there is no separate credential service provider.')
put('V2.3.1', PASS, 'Codes are 8 random digits from a rejection sampled CSPRNG value.')
put('V2.3.2', PASS, 'Passkeys (WebAuthn, including FIDO security keys that support user verification) can be enrolled and used. Tested with a software authenticator (test/passkey.test.mjs); not yet with real devices.')
put('V2.3.3', NA, 'No time bound authenticators to renew.')
put(rng('V2.4', 1, 5), NA, 'No passwords are stored.')
put('V2.5.1', PASS, 'The code is only ever sent by email and stored as a keyed hash.')
put('V2.5.2', PASS, 'No password hints or secret questions.')
put('V2.5.3', NA, 'No passwords.')
put('V2.5.4', PASS, 'No default or shared accounts.')
put('V2.5.5', NA, 'There is no authentication factor to change or replace.')
put('V2.5.6', PASS, 'Recovery is the same emailed one time code.')
put('V2.5.7', NA, 'No OTP or multi factor devices to lose.')
put(rng('V2.6', 1, 3), NA, 'No lookup secrets.')
put('V2.7.1', PASS, 'No SMS or phone call codes.')
put('V2.7.2', PASS, 'Codes expire after 10 minutes. Tested.')
put('V2.7.3', PASS, 'A code works once, only for the address it was asked for. Tested.')
put('V2.7.4', PART, 'Delivered by email through Resend over TLS. Email is a separate channel from the browser but not a hardened one.')
put('V2.7.5', PASS, 'Only a keyed hash (HMAC) of the code is stored.')
put('V2.7.6', PASS, '8 digits is about 26 bits; the standard asks for 20.')
put(rng('V2.8', 1, 7), NA, 'No time based one time passwords or biometrics.')
put(rng('V2.9', 1, 3), NA, 'No cryptographic authenticators for people.')
put('V2.10.1', PART, 'Product keys and API keys are static secrets. They are stored hashed (or as Worker secrets), scoped, revocable and replaceable.')
put('V2.10.2', NA, 'No service accounts with default credentials.')
put('V2.10.3', PASS, 'No passwords; keys and codes are stored as keyed hashes.')
put('V2.10.4', PASS, 'Secrets are Worker secrets, not in the repository; .dev.vars and .secrets are git ignored.')

# ---- V3 sessions
put('V3.1.1', PASS, 'The session lives in a cookie; nothing secret is in a URL.')
put('V3.2.1', PASS, 'A new cookie is issued on every sign in.')
put('V3.2.2', PASS, 'The cookie is an HMAC SHA 256 signed blob; it cannot be forged or guessed.')
put('V3.2.3', PASS, 'HttpOnly, Secure cookie. Nothing in browser storage.')
put('V3.2.4', PASS, 'HMAC SHA 256 via WebCrypto.')
put('V3.3.1', PASS, 'Signing out raises the account epoch, so the cookie stops working at once on every device. Tested.')
put('V3.3.2', PART, 'Sessions last 14 days (absolute). There is no idle timeout.')
put('V3.3.3', NA, 'There is no password to change.')
put('V3.3.4', PART, 'Signing out ends all sessions. There is no list of sessions to review.')
put('V3.4.1 V3.4.2 V3.4.3 V3.4.4', PASS, 'Cookie: __Host- prefix, Secure, HttpOnly, SameSite=Lax. Tested.')
put('V3.4.5', PASS, 'The __Host- prefix keeps it to this host and path.')
put('V3.5.1', NA, 'No OAuth trust relationships.')
put('V3.5.2', PART, 'API keys are static secrets by design for developers; scoped to sealing, hashed, revocable.')
put('V3.5.3', PASS, 'The stateless cookie is signed and checked against a server side epoch.')
put('V3.6.1 V3.6.2', NA, 'No federated identity.')
put('V3.7.1', PASS, 'Closing the account, making or revoking API keys and adding webhooks need a sign in from the last 15 minutes. Tested.')

# ---- V4 access control
put('V4.1.1 V4.1.2 V4.1.3 V4.1.5', PASS, 'Enforced in the Worker from the signed cookie or key, never from client supplied ids; least privilege (a key can only seal); denied by default, and an error handler fails closed.')
put('V4.2.1', PASS, 'Every query is scoped to the account; tests check that one account cannot read, withdraw, share or delete another\'s.')
put('V4.2.2', PASS, 'Writes need SameSite cookies, a JSON content type and a same site Origin (or a bearer key). Tested.')
put('V4.3.1', NA, 'There is no administrative interface.')
put('V4.3.2', PASS, 'Static assets have no directory listing.')
put('V4.3.3', PASS, 'Sensitive actions need a fresh sign in (V3.7.1).')

# ---- V5 validation
put('V5.1.1', PASS, 'Bodies are JSON; query values are read once.')
put('V5.1.2', PASS, 'Handlers pick named fields; nothing is bound wholesale from a request.')
put('V5.1.3', PASS, 'Fingerprints, ids, emails, domains, URLs and keys are matched against fixed patterns; text is cleaned and length limited.')
put('V5.1.4', PART, 'Types and lengths are checked in code and described in OpenAPI; there is no runtime schema validator.')
put('V5.1.5', NA, 'The service does no redirects.')
put('V5.2.1', NA, 'No HTML input is accepted.')
put('V5.2.2', PASS, 'cleanText strips control characters and limits length on every free text field.')
put('V5.2.3', PASS, 'Addresses are validated; the email subject and body are fixed text plus the code.')
put('V5.2.4', PASS, 'No eval or dynamic code.')
put('V5.2.5', NA, 'No templates.')
put('V5.2.6', PASS, 'Webhook URLs must be public https hosts on port 443; other upstreams are fixed.')
put('V5.2.7', PASS, 'No user supplied SVG. The badge is generated and escaped, with its own restrictive CSP.')
put('V5.2.8', NA, 'No user supplied template languages.')
put('V5.3.1 V5.3.2 V5.3.3', PASS, 'The page uses textContent; strict CSP (no inline script) backs it up. axe found no issues.')
put('V5.3.4', PASS, 'Every D1 statement is prepared and bound.')
put('V5.3.5', NA, 'Parameterised queries are used everywhere.')
put('V5.3.6', PASS, 'JSON.parse only.')
put('V5.3.7 V5.3.8 V5.3.9 V5.3.10', NA, 'No LDAP, operating system commands, file inclusion or XML.')
put(rng('V5.4', 1, 3), NA, 'JavaScript is memory safe.')
put('V5.5.1', PASS, 'Seals are signed; nothing else is serialized across the boundary.')
put('V5.5.2', NA, 'No XML parser.')
put('V5.5.3 V5.5.4', PASS, 'JSON only, parsed with JSON.parse.')

# ---- V6 cryptography
put('V6.1.1', PART, 'D1 is encrypted at rest by Cloudflare. Only a partly hidden email address is stored; the full address is not.')
put('V6.1.2 V6.1.3', NA, 'No health or financial data.')
put('V6.2.1', PASS, 'Verification failures return a generic result; no padding or similar oracles.')
put('V6.2.2', PASS, 'Ed25519, SHA 256, HMAC SHA 256 through WebCrypto.')
put('V6.2.3 V6.2.5 V6.2.6 V6.2.7', NA, 'Nothing is encrypted.')
put('V6.2.4', PART, 'Seals name their key id and algorithm, so algorithms and keys can change; there is no runtime switch.')
put('V6.2.8', PASS, 'Secret comparisons are constant time (safeEq and the product key digest compare).')
put('V6.3.1', PASS, 'All randomness is crypto.getRandomValues.')
put('V6.3.2', NA, 'No GUIDs.')
put('V6.3.3', PASS, 'The platform CSPRNG does not degrade under load.')
put('V6.4.1', PART, 'Secrets are Worker secrets. There is no separate key vault.')
put('V6.4.2', PART, 'The signing key is a non extractable key inside the isolate; it is not in a hardware module.')

# ---- V7 logging
put('V7.1.1', PASS, 'logEvent never receives codes, keys, cookies or full email addresses.')
put('V7.1.2', PASS, 'Account ids are hashes; no personal data in logs.')
put('V7.1.3', PART, 'Sign ins, failures, lockouts, sign outs, key creation, account deletion and errors are logged. Individual access control denials are not.')
put('V7.1.4', PART, 'Events carry a type and the account hash; Cloudflare adds the time and request. There is no separate correlation id.')
put('V7.2.1', PASS, 'All authentication decisions are logged without secrets.')
put('V7.2.2', PART, 'Failed access control decisions are returned (401, 403, 404) but not individually logged.')
put('V7.3.1', PASS, 'Logs are JSON encoded, so input cannot forge a line.')
put('V7.3.3', PASS, 'Logs are in Cloudflare, behind account access control.')
put('V7.3.4', PASS, 'Times are UTC.')
put('V7.4.1 V7.4.2 V7.4.3', PASS, 'A last resort handler returns a generic message and logs the detail.')

# ---- V8 data protection
put('V8.1.1 V8.1.2', PASS, 'API answers are no-store and nothing private is cached on servers.')
put('V8.1.3', PASS, 'Requests carry only what the action needs.')
put('V8.1.4', PART, 'Rate limits stop floods. Alerting is by Cloudflare Notifications and the status monitor, not a custom detector.')
put('V8.1.5', PART, 'D1 Time Travel gives 30 days of restore points. A test restore has not been done.')
put('V8.1.6', PART, 'Cloudflare manages D1. Exports of the log should be kept by you somewhere else (docs/operations.md).')
put('V8.2.1', PASS, 'no-store on API answers; static pages are public.')
put('V8.2.2', PASS, 'Nothing is kept in browser storage.')
put('V8.2.3', PASS, 'Signing out clears the account views and any key or secret shown once.')
put('V8.3.1', PASS, 'Sensitive values travel in bodies or headers. Seal ids and fingerprints in URLs are public by design.')
put('V8.3.2', PASS, 'People can download their data (/v1/export) and delete their account.')
put('V8.3.3', PASS, 'The privacy page says what is collected and why.')
put('V8.3.4', PART, 'Inventory is in the privacy page and docs/architecture.md; no formal protection level scheme.')
put('V8.3.5', NA, 'The service does not read sensitive data on behalf of staff, so there is nothing to audit.')
put('V8.3.6', NA, 'JavaScript does not allow overwriting memory.')
put('V8.3.7', PART, 'No application level encryption; relies on Cloudflare encryption at rest.')
put('V8.3.8', PART, 'Codes and counters expire; seals and the log are kept by design (stated in the Terms and privacy page).')

# ---- V9 communication
put('V9.1.1', PASS, 'HTTPS only, HSTS with includeSubDomains.')
put('V9.1.2 V9.1.3', PART, 'Cloudflare manages cipher suites and protocol versions. Set the minimum TLS version to 1.2 in the dashboard and run an SSL Labs test after deploy.')
put('V9.2.1 V9.2.3', PASS, 'Outbound connections verify certificates (platform default).')
put('V9.2.2', PART, 'DigiCert\'s time stamp server does not answer on https, so that one request is plain http. It carries only a digest, and the answer is a signed token that readers verify.')
put('V9.2.4', PASS, 'Handled by Cloudflare.')
put('V9.2.5', PASS, 'Failed outbound calls (time stamp, calendars, witnesses, webhooks) are logged.')

# ---- V10 malicious code
put('V10.1.1', PART, 'Scorecard runs; no dedicated static analysis (for example CodeQL) yet.')
put('V10.2.1', PASS, 'No phone home. The only third parties are the ones listed in docs/architecture.md and the privacy page.')
put('V10.2.2', NA, 'No device permissions are requested.')
put('V10.2.3 V10.2.4 V10.2.5 V10.2.6', PART, 'The code base is small and has been read in full; there is no automated scan for back doors or time bombs.')
put('V10.3.1', NA, 'No auto update feature.')
put('V10.3.2', PASS, 'All scripts are served from this site (pdf-lib and the QR library are vendored), so there is nothing external to pin with SRI. CSP script-src is self.')
put('V10.3.3', PASS, 'The seal subdomain points to this Worker only; no dangling DNS entries.')

# ---- V11 business logic
put('V11.1.1 V11.1.2', PASS, 'A reserved id must be reserved by the same account, is single use, and expires in an hour.')
put('V11.1.3 V11.1.4 V11.1.5', PASS, 'Daily limits per account and product, batch size, key and webhook counts, body sizes; all tested.')
put('V11.1.6', PASS, 'Counters are atomic upserts; the log append retries on conflict; a reserved id used twice fails on a unique key.')
put('V11.1.7 V11.1.8', PART, 'The status page and monitor show health; there is no detector for unusual business activity.')

# ---- V12 files
put('V12.1.1', PASS, 'The service accepts no file uploads; request bodies are capped at 64 KB (1 MB for batches).')
put('V12.1.2 V12.1.3 V12.2.1 V12.3.1 V12.3.2 V12.3.3 V12.3.4 V12.3.5 V12.3.6 V12.4.1 V12.4.2 V12.5.1 V12.5.2 V12.6.1', NA, 'Files are read in the browser and never reach the service.')

# ---- V13 API
put('V13.1.1', PASS, 'One JSON encoding throughout.')
put('V13.1.3', PASS, 'No keys or tokens in URLs (they are in headers or cookies).')
put('V13.1.4', PASS, 'Each route checks its own authorisation.')
put('V13.1.5', PASS, 'A missing or wrong Content-Type on a write is refused.')
put('V13.2.1', PASS, 'Each route accepts only the methods it uses (405 otherwise).')
put('V13.2.2', PART, 'Validation is in code and described in the OpenAPI document, which has its own test; no runtime schema validation.')
put('V13.2.3', PASS, 'Cookie authenticated writes need SameSite, JSON and a same site Origin.')
put('V13.2.5', PASS, 'application/json is required on every write.')
put('V13.2.6', PASS, 'TLS protects headers and bodies in transit.')
put('V13.3.1 V13.3.2 V13.4.1 V13.4.2', NA, 'No SOAP, XML or GraphQL.')

# ---- V14 configuration
put('V14.1.1', PART, 'Builds are repeatable (wrangler and the repository) but not automated end to end.')
put('V14.1.2', NA, 'No compiled code.')
put('V14.1.5', PART, 'Deployed configuration can be compared with wrangler.jsonc and keys.json in the repository; there is no automated drift check.')
put('V14.1.3', PASS, 'The runtime is managed and hardened by Cloudflare; the Worker config is in wrangler.jsonc.')
put('V14.1.4', PASS, 'The Worker, its configuration and its assets are redeployed from the repository with one command.')
put('V14.2.1', PASS, 'Dependabot and npm audit. Open findings are in development tools only (wrangler, ws).')
put('V14.2.2', PASS, 'Nothing unneeded is deployed (.assetsignore and a small repository).')
put('V14.2.3', PASS, 'No assets are loaded from a CDN.')
put('V14.2.4', PASS, 'Dependencies come from npm; the repository is on GitHub.')
put('V14.2.5', PASS, 'docs/sbom.cdx.json (CycloneDX), regenerated by npm run sbom.')
put('V14.2.6', NA, 'Third party libraries are few, vendored and not exposed beyond their use.')
put('V14.3.2', PASS, 'No debug mode in production; DEBUG_METRICS and MAIL_MOCK are test only.')
put('V14.3.3', PASS, 'No version information in responses.')
put('V14.4.1', PASS, 'Every response has a Content-Type.')
put('V14.4.2', PASS, 'API answers carry Content-Disposition: attachment; filename="api.json".')
put('V14.4.3', PASS, 'A strict CSP on pages (script-src self) and default-src none on API answers.')
put('V14.4.4 V14.4.5 V14.4.6 V14.4.7', PASS, 'nosniff, HSTS with includeSubDomains, Referrer-Policy no-referrer, X-Frame-Options DENY and frame-ancestors none on every response.')
put('V14.5.1', PASS, 'Only the methods in use are accepted; CORS pre flight only on public read routes.')
put('V14.5.2', PASS, 'Origin is used only as an extra CSRF check on cookie writes, never to authenticate.')
put('V14.5.3', PART, 'Public read only routes answer Access-Control-Allow-Origin: *, with no credentials. There is no allow list.')
put('V14.5.4', NA, 'No trusted proxy headers are used for authentication.')

# ---- build the report
def lvl(r): return 'L1' if r['level1'] else ('L2' if r['level2'] else ('L3' if r['level3'] else '-'))
live = [r for r in rows if 'DELETED' not in r['req_description']]
missing = [r['req_id'] for r in live if r['req_id'] not in V]
if missing: raise SystemExit('no verdict for ' + ', '.join(missing))
extra = [i for i in V if i not in {r['req_id'] for r in live}]
if extra: raise SystemExit('verdict for unknown ids ' + ', '.join(extra))

def count(pred):
    c = collections.Counter(V[r['req_id']][0] for r in live if pred(r))
    return c
def needed(r, level): return {'L1': r['level1'], 'L2': r['level1'] or r['level2'], 'L3': True}[level]
out = ['# OWASP ASVS 4.0.3 assessment', '',
       'A self assessment of Seal against every requirement in the OWASP Application Security Verification Standard 4.0.3',
       f'({len(rows)} listed, {len(rows) - len(live)} deleted or merged by OWASP, so {len(live)} assessed). Done by the people who wrote the code, in December 2026, from the code, the tests',
       'and the live configuration. **It has not been independently verified, and there has been no penetration test.** Treat "Met" as',
       '"we believe so, and here is the evidence", not as certification.', '',
       'Requirement text: OWASP ASVS 4.0.3, CC BY SA 4.0, https://github.com/OWASP/ASVS. Verdicts and notes: Extrafemi Labs.', '',
       '## Summary', '', '| Level | Requirements | Met | Partly | Not met | Not applicable |', '|---|---|---|---|---|---|']
for L, name in (('L1', 'Level 1'), ('L2', 'Level 2 (includes 1)'), ('L3', 'Level 3 (all)')):
    c = count(lambda r, L=L: needed(r, L))
    n = sum(c.values())
    out.append(f'| {name} | {n} | {c[PASS]} | {c[PART]} | {c[NOT]} | {c[NA]} |')
out += ['', 'Counting only requirements that apply (not applicable ones removed), Level 1 is '
        + '{:.0%}'.format(count(lambda r: needed(r, 'L1'))[PASS] / max(1, sum(v for k, v in count(lambda r: needed(r, 'L1')).items() if k != NA))) + ' met, Level 2 is '
        + '{:.0%}'.format(count(lambda r: needed(r, 'L2'))[PASS] / max(1, sum(v for k, v in count(lambda r: needed(r, 'L2')).items() if k != NA))) + ' met.', '']
out += ['## What is not met', '']
for r in live:
    st, note = V[r['req_id']]
    if st == NOT: out.append(f"- **{r['req_id']}** ({lvl(r)}): {note}")
out += ['', '## What is only partly met', '']
for r in live:
    st, note = V[r['req_id']]
    if st == PART and (r['level1'] or r['level2']): out.append(f"- **{r['req_id']}** ({lvl(r)}): {note}")
out += ['', '## What we found and fixed while doing this assessment', '',
        '- Signing out only cleared the cookie; a copied cookie stayed valid (V3.3.1). Sessions now carry a server side epoch that signing out raises.',
        '- The cookie had no `__Host-` prefix (V3.4.4) and lasted 30 days. Now `__Host-`, 14 days.',
        '- Closing the account, making API keys and adding webhooks needed no recent sign in (V3.7.1). They now need one from the last 15 minutes.',
        '- Request bodies had no size limit and unexpected errors could reach a caller (V5, V7.4.3). Bodies are capped; a last resort handler returns a generic message.',
        '- Full email addresses were stored (V8, V6.1.1). Only a partly hidden form is stored now, and older rows were converted.',
        '- API answers lacked a CSP, an attachment disposition and the other V14.4 headers. Added.',
        '- People could delete their data but not export it (V8.3.2). Added /v1/export.',
        '- Sign in codes were 6 digits; now 8 (about 26 bits, above the 20 bits the standard asks for).',
        '- Security events were not logged (V7.1.3, V7.2.1). Added.', '',
        '## The ledger', '']
chap = collections.OrderedDict()
for r in live: chap.setdefault((r['chapter_id'], r['chapter_name']), []).append(r)
for (cid, cname), rs in chap.items():
    out += [f'### {cid} {cname}', '', '| Id | Level | Verdict | Requirement | How |', '|---|---|---|---|---|']
    for r in rs:
        st, note = V[r['req_id']]
        req = re.sub(r'\s*\(\[C\d+\]\([^)]*\)(, \[C\d+\]\([^)]*\))*\)\.?', '', r['req_description']).replace('|', '/').replace('\n', ' ').strip()
        out.append(f"| {r['req_id']} | {lvl(r)} | {st} | {req} | {note.replace('|', '/')} |")
    out.append('')
open(os.path.join(here, '..', 'asvs.md'), 'w').write('\n'.join(out) + '\n')
c1, c2, c3 = (count(lambda r, L=L: needed(r, L)) for L in ('L1', 'L2', 'L3'))
print('assessed', len(live), '| L1', dict(c1), '| L2', dict(c2))
