# What recent incidents taught, and what Seal does about it

From the 2026 incident review (sources reported dates and counts differently, so treat figures as reported claims).
Status: **Done** is built and tested, **You** needs a setting only the owner can change.

| Incident pattern | Lesson | What Seal does | Status |
|---|---|---|---|
| Stolen long lived npm tokens (axios, the Shai Hulud worm, AsyncAPI) | A token that can publish is the whole prize | Release uses trusted publishing, no stored token; publishing needs an approval in a protected environment; `npm ci --ignore-scripts`; Dependabot cooldown of a week | Done; settings in `docs/supply-chain.md` (You) |
| Provenance on poisoned releases (keyv) | Provenance shows where a build ran, not that it is safe | Checksums and a Seal certificate on each release file, logged publicly; zero runtime dependencies in the libraries | Done |
| Hijacked and misconfigured GitHub Actions (GhostAction, tj-actions, `pull_request_target`) | An action by tag can be moved; secrets reach untrusted code | Every action pinned to a commit; read only permissions; no `pull_request_target`; deploys from the owner's machine so no cloud token is in CI | Done |
| DigiCert support breach (issued but unused credentials) | The weak point was the issuing process, not the cryptography | Reserved seal ids expire in an hour and bind to one account; alerts on a product key spike and on accounts hitting their limit; a second time stamp authority and Bitcoin, so one authority is not the only witness; key withdrawal drill documented | Done |
| Signing services used to launder trust (Fox Tempest) | An open signer can lend legitimacy to bad files | The result leads with who sealed it, whether their domain is verified, and how new the account is; says plainly a seal is not a safety claim; new accounts get 5 seals a day for 3 days; anyone can report a seal; the operator can withdraw one | Done |
| Data theft and extortion (Telus, DentaQuest, Nike), exposed databases | Data you do not hold cannot be stolen | Files never arrive; only a partly hidden email is stored; the log holds no personal data; each day old codes, counters, delivery records and alerts are deleted; production data is never copied into tests | Done |
| Phishing by phone, text and real time relay | An emailed code can be relayed by a live phisher | Passkeys (WebAuthn); once an account has one, API keys, webhooks, closing the account and changing passkeys need a passkey session; an email notice when one is added | Done, tested with a software authenticator, not real devices |
| Phished accounts of the people who run the service | Cloudflare, GitHub, npm, the registrar and the mail provider can each change Seal | Checklist in `docs/supply-chain.md` | You |
| Destructive attacks (the Stryker wiper) | Losing the only copy is losing the log | A daily audited copy of the log is committed to the `log-mirror` branch; every file seal also verifies without us | Done (workflow needs one run to create the branch) |
| A hijacked domain handing out attacker keys | A library that fetches keys trusts the network | Each library ships the keys of its release and the hash of the keys document; the registry seals that document in the public log, so every change to the keys is a dated public event | Done |
