# OWASP ASVS 4.0.3 assessment

A self assessment of Extrafemi Seal against every requirement in the OWASP Application Security Verification Standard 4.0.3
(286 listed, 8 deleted or merged by OWASP, so 278 assessed). Done by the people who wrote the code, in December 2026, from the code, the tests
and the live configuration. **It has not been independently verified, and there has been no penetration test.** Treat "Met" as
"we believe so, and here is the evidence", not as certification.

Requirement text: OWASP ASVS 4.0.3, CC BY SA 4.0, https://github.com/OWASP/ASVS. Verdicts and notes: Extrafemi Labs.

## Summary

| Level | Requirements | Met | Partly | Not met | Not applicable |
|---|---|---|---|---|---|
| Level 1 | 128 | 80 | 8 | 2 | 38 |
| Level 2 (includes 1) | 259 | 134 | 37 | 3 | 85 |
| Level 3 (all) | 278 | 137 | 46 | 7 | 88 |

Counting only requirements that apply (not applicable ones removed), Level 1 is 89% met, Level 2 is 77% met.

## What is not met

- **V2.2.2** (L1): Email is the only authenticator, and email is a weak one. Accepted for now; passkeys are the planned fix.
- **V2.2.3** (L1): No notification on a new sign in. There are no other authentication details to change.
- **V2.2.4** (L3): Phishing resistant, replay resistant sign in (passkeys or hardware keys) is not offered.
- **V2.2.5** (L3): Phishing resistant, replay resistant sign in (passkeys or hardware keys) is not offered.
- **V2.2.6** (L3): Phishing resistant, replay resistant sign in (passkeys or hardware keys) is not offered.
- **V2.2.7** (L3): Phishing resistant, replay resistant sign in (passkeys or hardware keys) is not offered.
- **V2.3.2** (L2): FIDO tokens are not supported yet.

## What is only partly met

- **V1.1.1** (L2): CONTRIBUTING.md, CI, tests on every change, Dependabot, Scorecard. No written SDLC document or sign off step.
- **V1.1.2** (L2): A threat model is in docs/architecture.md (Dec 2026). It is not repeated for each change.
- **V1.1.3** (L2): Security constraints live in tests (access control, limits, headers), not in written user stories.
- **V1.1.7** (L2): CONTRIBUTING.md and docs/ cover the rules; there is no separate secure coding checklist.
- **V1.2.3** (L2): People sign in one way (emailed code). Machines use API keys or product keys, a separate, deliberate mechanism.
- **V1.6.2** (L2): Keys are Cloudflare Worker secrets, imported as non extractable keys. There is no hardware vault.
- **V1.7.2** (L2): Cloudflare Workers Logs hold them remotely. Alerting is by Cloudflare Notifications and the status monitor, not a SIEM.
- **V1.8.1** (L2): The privacy page and docs/architecture.md list what is stored and why; there is no formal classification scheme.
- **V1.8.2** (L2): The privacy page and docs/architecture.md list what is stored and why; there is no formal classification scheme.
- **V1.10.1** (L2): GitHub with history. Change tickets and required reviews are not enforced; enable branch protection.
- **V1.14.3** (L2): Dependabot and npm audit flag old components; CI does not yet fail on them. Three high findings remain in the development tools (wrangler, ws), not in shipped code.
- **V1.14.4** (L2): Deploys are by wrangler from the repository; CI runs the tests but does not deploy.
- **V2.7.4** (L1): Delivered by email through Resend over TLS. Email is a separate channel from the browser but not a hardened one.
- **V2.10.1** (L2): Product keys and API keys are static secrets. They are stored hashed (or as Worker secrets), scoped, revocable and replaceable.
- **V3.3.2** (L1): Sessions last 14 days (absolute). There is no idle timeout.
- **V3.3.4** (L2): Signing out ends all sessions. There is no list of sessions to review.
- **V3.5.2** (L2): API keys are static secrets by design for developers; scoped to sealing, hashed, revocable.
- **V5.1.4** (L1): Types and lengths are checked in code and described in OpenAPI; there is no runtime schema validator.
- **V6.1.1** (L2): D1 is encrypted at rest by Cloudflare. Only a partly hidden email address is stored; the full address is not.
- **V6.2.4** (L2): Seals name their key id and algorithm, so algorithms and keys can change; there is no runtime switch.
- **V6.4.1** (L2): Secrets are Worker secrets. There is no separate key vault.
- **V6.4.2** (L2): The signing key is a non extractable key inside the isolate; it is not in a hardware module.
- **V7.1.3** (L2): Sign ins, failures, lockouts, sign outs, key creation, account deletion and errors are logged. Individual access control denials are not.
- **V7.1.4** (L2): Events carry a type and the account hash; Cloudflare adds the time and request. There is no separate correlation id.
- **V7.2.2** (L2): Failed access control decisions are returned (401, 403, 404) but not individually logged.
- **V8.1.4** (L2): Rate limits stop floods. Alerting is by Cloudflare Notifications and the status monitor, not a custom detector.
- **V8.3.4** (L1): Inventory is in the privacy page and docs/architecture.md; no formal protection level scheme.
- **V8.3.7** (L2): No application level encryption; relies on Cloudflare encryption at rest.
- **V8.3.8** (L2): Codes and counters expire; seals and the log are kept by design (stated in the Terms and privacy page).
- **V9.1.2** (L1): Cloudflare manages cipher suites and protocol versions. Set the minimum TLS version to 1.2 in the dashboard and run an SSL Labs test after deploy.
- **V9.1.3** (L1): Cloudflare manages cipher suites and protocol versions. Set the minimum TLS version to 1.2 in the dashboard and run an SSL Labs test after deploy.
- **V9.2.2** (L2): DigiCert's time stamp server does not answer on https, so that one request is plain http. It carries only a digest, and the answer is a signed token that readers verify.
- **V11.1.7** (L2): The status page and monitor show health; there is no detector for unusual business activity.
- **V11.1.8** (L2): The status page and monitor show health; there is no detector for unusual business activity.
- **V13.2.2** (L1): Validation is in code and described in the OpenAPI document, which has its own test; no runtime schema validation.
- **V14.1.1** (L2): Builds are repeatable (wrangler and the repository) but not automated end to end.
- **V14.5.3** (L1): Public read only routes answer Access-Control-Allow-Origin: *, with no credentials. There is no allow list.

## What we found and fixed while doing this assessment

- Signing out only cleared the cookie; a copied cookie stayed valid (V3.3.1). Sessions now carry a server side epoch that signing out raises.
- The cookie had no `__Host-` prefix (V3.4.4) and lasted 30 days. Now `__Host-`, 14 days.
- Closing the account, making API keys and adding webhooks needed no recent sign in (V3.7.1). They now need one from the last 15 minutes.
- Request bodies had no size limit and unexpected errors could reach a caller (V5, V7.4.3). Bodies are capped; a last resort handler returns a generic message.
- Full email addresses were stored (V8, V6.1.1). Only a partly hidden form is stored now, and older rows were converted.
- API answers lacked a CSP, an attachment disposition and the other V14.4 headers. Added.
- People could delete their data but not export it (V8.3.2). Added /v1/export.
- Sign in codes were 6 digits; now 8 (about 26 bits, above the 20 bits the standard asks for).
- Security events were not logged (V7.1.3, V7.2.1). Added.

## The ledger

### V1 Architecture, Design and Threat Modeling

| Id | Level | Verdict | Requirement | How |
|---|---|---|---|---|
| V1.1.1 | L2 | Partly | Verify the use of a secure software development lifecycle that addresses security in all stages of development. | CONTRIBUTING.md, CI, tests on every change, Dependabot, Scorecard. No written SDLC document or sign off step. |
| V1.1.2 | L2 | Partly | Verify the use of threat modeling for every design change or sprint planning to identify threats, plan for countermeasures, facilitate appropriate risk responses, and guide security testing. | A threat model is in docs/architecture.md (Dec 2026). It is not repeated for each change. |
| V1.1.3 | L2 | Partly | Verify that all user stories and features contain functional security constraints, such as "As a user, I should be able to view and edit my profile. I should not be able to view or edit anyone else's profile" | Security constraints live in tests (access control, limits, headers), not in written user stories. |
| V1.1.4 | L2 | Met | Verify documentation and justification of all the application's trust boundaries, components, and significant data flows. | docs/architecture.md lists components, trust boundaries and data flows. |
| V1.1.5 | L2 | Met | Verify definition and security analysis of the application's high-level architecture and all connected remote services. | docs/architecture.md covers the connected services: Cloudflare, Resend, two time stamp authorities, OpenTimestamps, DNS over HTTPS, webhooks. |
| V1.1.6 | L2 | Met | Verify implementation of centralized, simple (economy of design), vetted, secure, and reusable security controls to avoid duplicate, missing, ineffective, or insecure controls. | One module each for sessions and codes (accounts.mjs), headers and body limits (http.mjs), API keys (apikeys.mjs), keys (keys.mjs). |
| V1.1.7 | L2 | Partly | Verify availability of a secure coding checklist, security requirements, guideline, or policy to all developers and testers. | CONTRIBUTING.md and docs/ cover the rules; there is no separate secure coding checklist. |
| V1.2.1 | L2 | Not applicable | Verify the use of unique or special low-privilege operating system accounts for all application components, services, and servers. | A Worker runs in a Cloudflare isolate; there are no operating system accounts to manage. |
| V1.2.2 | L2 | Met | Verify that communications between application components, including APIs, middleware and data layers, are authenticated. Components should have the least necessary privileges needed. | Worker to D1 uses a Cloudflare binding; products authenticate with bearer keys; the witness is called over https and checks signatures. |
| V1.2.3 | L2 | Partly | Verify that the application uses a single vetted authentication mechanism that is known to be secure, can be extended to include strong authentication, and has sufficient logging and monitoring to detect account abuse or breaches. | People sign in one way (emailed code). Machines use API keys or product keys, a separate, deliberate mechanism. |
| V1.2.4 | L2 | Met | Verify that all authentication pathways and identity management APIs implement consistent authentication security control strength, such that there are no weaker alternatives per the risk of the application. | Every human route goes through userFrom, every developer route through actor; same limits and checks. |
| V1.4.1 | L2 | Met | Verify that trusted enforcement points, such as access control gateways, servers, and serverless functions, enforce access controls. Never enforce access controls on the client. | Access control is enforced in the Worker, never in the page. |
| V1.4.4 | L2 | Met | Verify the application uses a single and well-vetted access control mechanism for accessing protected data and resources. All requests must pass through this single mechanism to avoid copy and paste or insecure alternative paths. | userFrom, actor and productFor are the only ways in, and every handler calls one first. |
| V1.4.5 | L2 | Met | Verify that attribute or feature-based access control is used whereby the code checks the user's authorization for a feature/data item rather than just their role. Permissions should still be allocated using roles. | Each query is filtered by the account id (resource level), and routes check what a credential may do (feature level). |
| V1.5.1 | L2 | Met | Verify that input and output requirements clearly define how to handle and process data based on type, content, and applicable laws, regulations, and other policy compliance. | Formats are specified in /spec and docs/architecture.md; data is JSON, hex, JWS. |
| V1.5.2 | L2 | Met | Verify that serialization is not used when communicating with untrusted clients. If this is not possible, ensure that adequate integrity controls (and possibly encryption if sensitive data is sent) are enforced to prevent deserialization attacks including object injection. | No object serialization with untrusted clients; JSON only, and seals are signed. |
| V1.5.3 | L2 | Met | Verify that input validation is enforced on a trusted service layer. | All validation is in the Worker. |
| V1.5.4 | L2 | Met | Verify that output encoding occurs close to or by the interpreter for which it is intended. | The page writes text with textContent; the Worker builds JSON with JSON.stringify and escapes the SVG badge. |
| V1.6.1 | L2 | Met | Verify that there is an explicit policy for management of cryptographic keys and that a cryptographic key lifecycle follows a key management standard such as NIST SP 800-57. | docs/keys.md is the key policy: purposes, rotation, withdrawal. |
| V1.6.2 | L2 | Partly | Verify that consumers of cryptographic services protect key material and other secrets by using key vaults or API based alternatives. | Keys are Cloudflare Worker secrets, imported as non extractable keys. There is no hardware vault. |
| V1.6.3 | L2 | Met | Verify that all keys and passwords are replaceable and are part of a well-defined process to re-encrypt sensitive data. | Keys can be replaced (rotation, AUTH_SECRET_PREV). Nothing is encrypted with them, so nothing needs re encrypting. |
| V1.6.4 | L2 | Met | Verify that the architecture treats client-side secrets--such as symmetric keys, passwords, or API tokens--as insecure and never uses them to protect or access sensitive data. | No client side secrets. API keys are shown once and stored hashed. |
| V1.7.1 | L2 | Met | Verify that a common logging format and approach is used across the system. | Security events are one JSON line each (logEvent). |
| V1.7.2 | L2 | Partly | Verify that logs are securely transmitted to a preferably remote system for analysis, detection, alerting, and escalation. | Cloudflare Workers Logs hold them remotely. Alerting is by Cloudflare Notifications and the status monitor, not a SIEM. |
| V1.8.1 | L2 | Partly | Verify that all sensitive data is identified and classified into protection levels. | The privacy page and docs/architecture.md list what is stored and why; there is no formal classification scheme. |
| V1.8.2 | L2 | Partly | Verify that all protection levels have an associated set of protection requirements, such as encryption requirements, integrity requirements, retention, privacy and other confidentiality requirements, and that these are applied in the architecture. | The privacy page and docs/architecture.md list what is stored and why; there is no formal classification scheme. |
| V1.9.1 | L2 | Met | Verify the application encrypts communications between components, particularly when these components are in different containers, systems, sites, or cloud providers. | TLS on every connection the Worker makes or accepts, except the DigiCert time stamp request (see V9.2.2). |
| V1.9.2 | L2 | Met | Verify that application components verify the authenticity of each side in a communication link to prevent person-in-the-middle attacks. For example, application components should validate TLS certificates and chains. | Upstreams are fixed https hosts verified by the platform, apart from the time stamp request, whose answer is a signed token. |
| V1.10.1 | L2 | Partly | Verify that a source code control system is in use, with procedures to ensure that check-ins are accompanied by issues or change tickets. The source code control system should have access control and identifiable users to allow traceability of any changes. | GitHub with history. Change tickets and required reviews are not enforced; enable branch protection. |
| V1.11.1 | L2 | Met | Verify the definition and documentation of all application components in terms of the business or security functions they provide. | docs/architecture.md describes each component. |
| V1.11.2 | L2 | Met | Verify that all high-value business logic flows, including authentication, session management and access control, do not share unsynchronized state. | Authentication, sessions and access control share no unsynchronised state; counters are atomic upserts. |
| V1.11.3 | L3 | Partly | Verify that all high-value business logic flows, including authentication, session management and access control are thread safe and resistant to time-of-check and time-of-use race conditions. | Race prone steps are atomic or retried (log append retries on conflict; reserved ids are single use by a unique key). No formal analysis. |
| V1.12.2 | L2 | Not applicable | Verify that user-uploaded files - if required to be displayed or downloaded from the application - are served by either octet stream downloads, or from an unrelated domain, such as a cloud file storage bucket. Implement a suitable Content Security Policy (CSP) to reduce the risk from XSS vectors or other attacks from the uploaded file. | The service stores no uploaded files. |
| V1.14.1 | L2 | Met | Verify the segregation of components of differing trust levels through well-defined security controls, firewall rules, API gateways, reverse proxies, cloud-based security groups, or similar mechanisms. | One Worker with one D1 binding; the witness is a separate Worker; Cloudflare isolates them. |
| V1.14.2 | L2 | Not applicable | Verify that binary signatures, trusted connections, and verified endpoints are used to deploy binaries to remote devices. | No binaries are deployed to remote devices. |
| V1.14.3 | L2 | Partly | Verify that the build pipeline warns of out-of-date or insecure components and takes appropriate actions. | Dependabot and npm audit flag old components; CI does not yet fail on them. Three high findings remain in the development tools (wrangler, ws), not in shipped code. |
| V1.14.4 | L2 | Partly | Verify that the build pipeline contains a build step to automatically build and verify the secure deployment of the application, particularly if the application infrastructure is software defined, such as cloud environment build scripts. | Deploys are by wrangler from the repository; CI runs the tests but does not deploy. |
| V1.14.5 | L2 | Met | Verify that application deployments adequately sandbox, containerize and/or isolate at the network level to delay and deter attackers from attacking other applications, especially when they are performing sensitive or dangerous actions such as deserialization. | Workers run in isolates; there is no shared host. |
| V1.14.6 | L2 | Met | Verify the application does not use unsupported, insecure, or deprecated client-side technologies such as NSAPI plugins, Flash, Shockwave, ActiveX, Silverlight, NACL, or client-side Java applets. | No browser plugins or deprecated client technology. |

### V2 Authentication

| Id | Level | Verdict | Requirement | How |
|---|---|---|---|---|
| V2.1.1 | L1 | Not applicable | Verify that user set passwords are at least 12 characters in length (after multiple spaces are combined). | There are no passwords. People sign in with a code sent to their email. |
| V2.1.2 | L1 | Not applicable | Verify that passwords of at least 64 characters are permitted, and that passwords of more than 128 characters are denied. | There are no passwords. People sign in with a code sent to their email. |
| V2.1.3 | L1 | Not applicable | Verify that password truncation is not performed. However, consecutive multiple spaces may be replaced by a single space. | There are no passwords. People sign in with a code sent to their email. |
| V2.1.4 | L1 | Not applicable | Verify that any printable Unicode character, including language neutral characters such as spaces and Emojis are permitted in passwords. | There are no passwords. People sign in with a code sent to their email. |
| V2.1.5 | L1 | Not applicable | Verify users can change their password. | There are no passwords. People sign in with a code sent to their email. |
| V2.1.6 | L1 | Not applicable | Verify that password change functionality requires the user's current and new password. | There are no passwords. People sign in with a code sent to their email. |
| V2.1.7 | L1 | Not applicable | Verify that passwords submitted during account registration, login, and password change are checked against a set of breached passwords either locally (such as the top 1,000 or 10,000 most common passwords which match the system's password policy) or using an external API. If using an API a zero knowledge proof or other mechanism should be used to ensure that the plain text password is not sent or used in verifying the breach status of the password. If the password is breached, the application must require the user to set a new non-breached password. | There are no passwords. People sign in with a code sent to their email. |
| V2.1.8 | L1 | Not applicable | Verify that a password strength meter is provided to help users set a stronger password. | There are no passwords. People sign in with a code sent to their email. |
| V2.1.9 | L1 | Not applicable | Verify that there are no password composition rules limiting the type of characters permitted. There should be no requirement for upper or lower case or numbers or special characters. | There are no passwords. People sign in with a code sent to their email. |
| V2.1.10 | L1 | Not applicable | Verify that there are no periodic credential rotation or password history requirements. | There are no passwords. People sign in with a code sent to their email. |
| V2.1.11 | L1 | Not applicable | Verify that "paste" functionality, browser password helpers, and external password managers are permitted. | There are no passwords. People sign in with a code sent to their email. |
| V2.1.12 | L1 | Not applicable | Verify that the user can choose to either temporarily view the entire masked password, or temporarily view the last typed character of the password on platforms that do not have this as built-in functionality. | There are no passwords. People sign in with a code sent to their email. |
| V2.2.1 | L1 | Met | Verify that anti-automation controls are effective at mitigating breached credential testing, brute force, and account lockout attacks. Such controls include blocking the most common breached passwords, soft lockouts, rate limiting, CAPTCHA, ever increasing delays between attempts, IP address restrictions, or risk-based restrictions such as location, first login on a device, recent attempts to unlock the account, or similar. Verify that no more than 100 failed attempts per hour is possible on a single account. | Codes: 5 tries, 10 minutes, limits per address (5 an hour) and per network address (20 an hour); verification 60 an hour per address. Tested. |
| V2.2.2 | L1 | Not met | Verify that the use of weak authenticators (such as SMS and email) is limited to secondary verification and transaction approval and not as a replacement for more secure authentication methods. Verify that stronger methods are offered before weak methods, users are aware of the risks, or that proper measures are in place to limit the risks of account compromise. | Email is the only authenticator, and email is a weak one. Accepted for now; passkeys are the planned fix. |
| V2.2.3 | L1 | Not met | Verify that secure notifications are sent to users after updates to authentication details, such as credential resets, email or address changes, logging in from unknown or risky locations. The use of push notifications - rather than SMS or email - is preferred, but in the absence of push notifications, SMS or email is acceptable as long as no sensitive information is disclosed in the notification. | No notification on a new sign in. There are no other authentication details to change. |
| V2.2.4 | L3 | Not met | Verify impersonation resistance against phishing, such as the use of multi-factor authentication, cryptographic devices with intent (such as connected keys with a push to authenticate), or at higher AAL levels, client-side certificates. | Phishing resistant, replay resistant sign in (passkeys or hardware keys) is not offered. |
| V2.2.5 | L3 | Not met | Verify that where a Credential Service Provider (CSP) and the application verifying authentication are separated, mutually authenticated TLS is in place between the two endpoints. | Phishing resistant, replay resistant sign in (passkeys or hardware keys) is not offered. |
| V2.2.6 | L3 | Not met | Verify replay resistance through the mandated use of One-time Passwords (OTP) devices, cryptographic authenticators, or lookup codes. | Phishing resistant, replay resistant sign in (passkeys or hardware keys) is not offered. |
| V2.2.7 | L3 | Not met | Verify intent to authenticate by requiring the entry of an OTP token or user-initiated action such as a button press on a FIDO hardware key. | Phishing resistant, replay resistant sign in (passkeys or hardware keys) is not offered. |
| V2.3.1 | L1 | Met | Verify system generated initial passwords or activation codes SHOULD be securely randomly generated, SHOULD be at least 6 characters long, and MAY contain letters and numbers, and expire after a short period of time. These initial secrets must not be permitted to become the long term password. | Codes are 8 random digits from a rejection sampled CSPRNG value. |
| V2.3.2 | L2 | Not met | Verify that enrollment and use of user-provided authentication devices are supported, such as a U2F or FIDO tokens. | FIDO tokens are not supported yet. |
| V2.3.3 | L2 | Not applicable | Verify that renewal instructions are sent with sufficient time to renew time bound authenticators. | No time bound authenticators to renew. |
| V2.4.1 | L2 | Not applicable | Verify that passwords are stored in a form that is resistant to offline attacks. Passwords SHALL be salted and hashed using an approved one-way key derivation or password hashing function. Key derivation and password hashing functions take a password, a salt, and a cost factor as inputs when generating a password hash. | No passwords are stored. |
| V2.4.2 | L2 | Not applicable | Verify that the salt is at least 32 bits in length and be chosen arbitrarily to minimize salt value collisions among stored hashes. For each credential, a unique salt value and the resulting hash SHALL be stored. | No passwords are stored. |
| V2.4.3 | L2 | Not applicable | Verify that if PBKDF2 is used, the iteration count SHOULD be as large as verification server performance will allow, typically at least 100,000 iterations. | No passwords are stored. |
| V2.4.4 | L2 | Not applicable | Verify that if bcrypt is used, the work factor SHOULD be as large as verification server performance will allow, with a minimum of 10. | No passwords are stored. |
| V2.4.5 | L2 | Not applicable | Verify that an additional iteration of a key derivation function is performed, using a salt value that is secret and known only to the verifier. Generate the salt value using an approved random bit generator [SP 800-90Ar1] and provide at least the minimum security strength specified in the latest revision of SP 800-131A. The secret salt value SHALL be stored separately from the hashed passwords (e.g., in a specialized device like a hardware security module). | No passwords are stored. |
| V2.5.1 | L1 | Met | Verify that a system generated initial activation or recovery secret is not sent in clear text to the user. | The code is only ever sent by email and stored as a keyed hash. |
| V2.5.2 | L1 | Met | Verify password hints or knowledge-based authentication (so-called "secret questions") are not present. | No password hints or secret questions. |
| V2.5.3 | L1 | Not applicable | Verify password credential recovery does not reveal the current password in any way. | No passwords. |
| V2.5.4 | L1 | Met | Verify shared or default accounts are not present (e.g. "root", "admin", or "sa"). | No default or shared accounts. |
| V2.5.5 | L1 | Not applicable | Verify that if an authentication factor is changed or replaced, that the user is notified of this event. | There is no authentication factor to change or replace. |
| V2.5.6 | L1 | Met | Verify forgotten password, and other recovery paths use a secure recovery mechanism, such as time-based OTP (TOTP) or other soft token, mobile push, or another offline recovery mechanism. | Recovery is the same emailed one time code. |
| V2.5.7 | L2 | Not applicable | Verify that if OTP or multi-factor authentication factors are lost, that evidence of identity proofing is performed at the same level as during enrollment. | No OTP or multi factor devices to lose. |
| V2.6.1 | L2 | Not applicable | Verify that lookup secrets can be used only once. | No lookup secrets. |
| V2.6.2 | L2 | Not applicable | Verify that lookup secrets have sufficient randomness (112 bits of entropy), or if less than 112 bits of entropy, salted with a unique and random 32-bit salt and hashed with an approved one-way hash. | No lookup secrets. |
| V2.6.3 | L2 | Not applicable | Verify that lookup secrets are resistant to offline attacks, such as predictable values. | No lookup secrets. |
| V2.7.1 | L1 | Met | Verify that clear text out of band (NIST "restricted") authenticators, such as SMS or PSTN, are not offered by default, and stronger alternatives such as push notifications are offered first. | No SMS or phone call codes. |
| V2.7.2 | L1 | Met | Verify that the out of band verifier expires out of band authentication requests, codes, or tokens after 10 minutes. | Codes expire after 10 minutes. Tested. |
| V2.7.3 | L1 | Met | Verify that the out of band verifier authentication requests, codes, or tokens are only usable once, and only for the original authentication request. | A code works once, only for the address it was asked for. Tested. |
| V2.7.4 | L1 | Partly | Verify that the out of band authenticator and verifier communicates over a secure independent channel. | Delivered by email through Resend over TLS. Email is a separate channel from the browser but not a hardened one. |
| V2.7.5 | L2 | Met | Verify that the out of band verifier retains only a hashed version of the authentication code. | Only a keyed hash (HMAC) of the code is stored. |
| V2.7.6 | L2 | Met | Verify that the initial authentication code is generated by a secure random number generator, containing at least 20 bits of entropy (typically a six digital random number is sufficient). | 8 digits is about 26 bits; the standard asks for 20. |
| V2.8.1 | L1 | Not applicable | Verify that time-based OTPs have a defined lifetime before expiring. | No time based one time passwords or biometrics. |
| V2.8.2 | L2 | Not applicable | Verify that symmetric keys used to verify submitted OTPs are highly protected, such as by using a hardware security module or secure operating system based key storage. | No time based one time passwords or biometrics. |
| V2.8.3 | L2 | Not applicable | Verify that approved cryptographic algorithms are used in the generation, seeding, and verification of OTPs. | No time based one time passwords or biometrics. |
| V2.8.4 | L2 | Not applicable | Verify that time-based OTP can be used only once within the validity period. | No time based one time passwords or biometrics. |
| V2.8.5 | L2 | Not applicable | Verify that if a time-based multi-factor OTP token is re-used during the validity period, it is logged and rejected with secure notifications being sent to the holder of the device. | No time based one time passwords or biometrics. |
| V2.8.6 | L2 | Not applicable | Verify physical single-factor OTP generator can be revoked in case of theft or other loss. Ensure that revocation is immediately effective across logged in sessions, regardless of location. | No time based one time passwords or biometrics. |
| V2.8.7 | L2 | Not applicable | Verify that biometric authenticators are limited to use only as secondary factors in conjunction with either something you have and something you know. | No time based one time passwords or biometrics. |
| V2.9.1 | L2 | Not applicable | Verify that cryptographic keys used in verification are stored securely and protected against disclosure, such as using a Trusted Platform Module (TPM) or Hardware Security Module (HSM), or an OS service that can use this secure storage. | No cryptographic authenticators for people. |
| V2.9.2 | L2 | Not applicable | Verify that the challenge nonce is at least 64 bits in length, and statistically unique or unique over the lifetime of the cryptographic device. | No cryptographic authenticators for people. |
| V2.9.3 | L2 | Not applicable | Verify that approved cryptographic algorithms are used in the generation, seeding, and verification. | No cryptographic authenticators for people. |
| V2.10.1 | L2 | Partly | Verify that intra-service secrets do not rely on unchanging credentials such as passwords, API keys or shared accounts with privileged access. | Product keys and API keys are static secrets. They are stored hashed (or as Worker secrets), scoped, revocable and replaceable. |
| V2.10.2 | L2 | Not applicable | Verify that if passwords are required for service authentication, the service account used is not a default credential. (e.g. root/root or admin/admin are default in some services during installation). | No service accounts with default credentials. |
| V2.10.3 | L2 | Met | Verify that passwords are stored with sufficient protection to prevent offline recovery attacks, including local system access. | No passwords; keys and codes are stored as keyed hashes. |
| V2.10.4 | L2 | Met | Verify passwords, integrations with databases and third-party systems, seeds and internal secrets, and API keys are managed securely and not included in the source code or stored within source code repositories. Such storage SHOULD resist offline attacks. The use of a secure software key store (L1), hardware TPM, or an HSM (L3) is recommended for password storage. | Secrets are Worker secrets, not in the repository; .dev.vars and .secrets are git ignored. |

### V3 Session Management

| Id | Level | Verdict | Requirement | How |
|---|---|---|---|---|
| V3.1.1 | L1 | Met | Verify the application never reveals session tokens in URL parameters. | The session lives in a cookie; nothing secret is in a URL. |
| V3.2.1 | L1 | Met | Verify the application generates a new session token on user authentication. | A new cookie is issued on every sign in. |
| V3.2.2 | L1 | Met | Verify that session tokens possess at least 64 bits of entropy. | The cookie is an HMAC SHA 256 signed blob; it cannot be forged or guessed. |
| V3.2.3 | L1 | Met | Verify the application only stores session tokens in the browser using secure methods such as appropriately secured cookies (see section 3.4) or HTML 5 session storage. | HttpOnly, Secure cookie. Nothing in browser storage. |
| V3.2.4 | L2 | Met | Verify that session tokens are generated using approved cryptographic algorithms. | HMAC SHA 256 via WebCrypto. |
| V3.3.1 | L1 | Met | Verify that logout and expiration invalidate the session token, such that the back button or a downstream relying party does not resume an authenticated session, including across relying parties. | Signing out raises the account epoch, so the cookie stops working at once on every device. Tested. |
| V3.3.2 | L1 | Partly | If authenticators permit users to remain logged in, verify that re-authentication occurs periodically both when actively used or after an idle period. | Sessions last 14 days (absolute). There is no idle timeout. |
| V3.3.3 | L2 | Not applicable | Verify that the application gives the option to terminate all other active sessions after a successful password change (including change via password reset/recovery), and that this is effective across the application, federated login (if present), and any relying parties. | There is no password to change. |
| V3.3.4 | L2 | Partly | Verify that users are able to view and (having re-entered login credentials) log out of any or all currently active sessions and devices. | Signing out ends all sessions. There is no list of sessions to review. |
| V3.4.1 | L1 | Met | Verify that cookie-based session tokens have the 'Secure' attribute set. | Cookie: __Host- prefix, Secure, HttpOnly, SameSite=Lax. Tested. |
| V3.4.2 | L1 | Met | Verify that cookie-based session tokens have the 'HttpOnly' attribute set. | Cookie: __Host- prefix, Secure, HttpOnly, SameSite=Lax. Tested. |
| V3.4.3 | L1 | Met | Verify that cookie-based session tokens utilize the 'SameSite' attribute to limit exposure to cross-site request forgery attacks. | Cookie: __Host- prefix, Secure, HttpOnly, SameSite=Lax. Tested. |
| V3.4.4 | L1 | Met | Verify that cookie-based session tokens use the "__Host-" prefix so cookies are only sent to the host that initially set the cookie. | Cookie: __Host- prefix, Secure, HttpOnly, SameSite=Lax. Tested. |
| V3.4.5 | L1 | Met | Verify that if the application is published under a domain name with other applications that set or use session cookies that might disclose the session cookies, set the path attribute in cookie-based session tokens using the most precise path possible. | The __Host- prefix keeps it to this host and path. |
| V3.5.1 | L2 | Not applicable | Verify the application allows users to revoke OAuth tokens that form trust relationships with linked applications. | No OAuth trust relationships. |
| V3.5.2 | L2 | Partly | Verify the application uses session tokens rather than static API secrets and keys, except with legacy implementations. | API keys are static secrets by design for developers; scoped to sealing, hashed, revocable. |
| V3.5.3 | L2 | Met | Verify that stateless session tokens use digital signatures, encryption, and other countermeasures to protect against tampering, enveloping, replay, null cipher, and key substitution attacks. | The stateless cookie is signed and checked against a server side epoch. |
| V3.6.1 | L3 | Not applicable | Verify that Relying Parties (RPs) specify the maximum authentication time to Credential Service Providers (CSPs) and that CSPs re-authenticate the user if they haven't used a session within that period. | No federated identity. |
| V3.6.2 | L3 | Not applicable | Verify that Credential Service Providers (CSPs) inform Relying Parties (RPs) of the last authentication event, to allow RPs to determine if they need to re-authenticate the user. | No federated identity. |
| V3.7.1 | L1 | Met | Verify the application ensures a full, valid login session or requires re-authentication or secondary verification before allowing any sensitive transactions or account modifications. | Closing the account, making or revoking API keys and adding webhooks need a sign in from the last 15 minutes. Tested. |

### V4 Access Control

| Id | Level | Verdict | Requirement | How |
|---|---|---|---|---|
| V4.1.1 | L1 | Met | Verify that the application enforces access control rules on a trusted service layer, especially if client-side access control is present and could be bypassed. | Enforced in the Worker from the signed cookie or key, never from client supplied ids; least privilege (a key can only seal); denied by default, and an error handler fails closed. |
| V4.1.2 | L1 | Met | Verify that all user and data attributes and policy information used by access controls cannot be manipulated by end users unless specifically authorized. | Enforced in the Worker from the signed cookie or key, never from client supplied ids; least privilege (a key can only seal); denied by default, and an error handler fails closed. |
| V4.1.3 | L1 | Met | Verify that the principle of least privilege exists - users should only be able to access functions, data files, URLs, controllers, services, and other resources, for which they possess specific authorization. This implies protection against spoofing and elevation of privilege. | Enforced in the Worker from the signed cookie or key, never from client supplied ids; least privilege (a key can only seal); denied by default, and an error handler fails closed. |
| V4.1.5 | L1 | Met | Verify that access controls fail securely including when an exception occurs. | Enforced in the Worker from the signed cookie or key, never from client supplied ids; least privilege (a key can only seal); denied by default, and an error handler fails closed. |
| V4.2.1 | L1 | Met | Verify that sensitive data and APIs are protected against Insecure Direct Object Reference (IDOR) attacks targeting creation, reading, updating and deletion of records, such as creating or updating someone else's record, viewing everyone's records, or deleting all records. | Every query is scoped to the account; tests check that one account cannot read, withdraw, share or delete another's. |
| V4.2.2 | L1 | Met | Verify that the application or framework enforces a strong anti-CSRF mechanism to protect authenticated functionality, and effective anti-automation or anti-CSRF protects unauthenticated functionality. | Writes need SameSite cookies, a JSON content type and a same site Origin (or a bearer key). Tested. |
| V4.3.1 | L1 | Not applicable | Verify administrative interfaces use appropriate multi-factor authentication to prevent unauthorized use. | There is no administrative interface. |
| V4.3.2 | L1 | Met | Verify that directory browsing is disabled unless deliberately desired. Additionally, applications should not allow discovery or disclosure of file or directory metadata, such as Thumbs.db, .DS_Store, .git or .svn folders. | Static assets have no directory listing. |
| V4.3.3 | L2 | Met | Verify the application has additional authorization (such as step up or adaptive authentication) for lower value systems, and / or segregation of duties for high value applications to enforce anti-fraud controls as per the risk of application and past fraud. | Sensitive actions need a fresh sign in (V3.7.1). |

### V5 Validation, Sanitization and Encoding

| Id | Level | Verdict | Requirement | How |
|---|---|---|---|---|
| V5.1.1 | L1 | Met | Verify that the application has defenses against HTTP parameter pollution attacks, particularly if the application framework makes no distinction about the source of request parameters (GET, POST, cookies, headers, or environment variables). | Bodies are JSON; query values are read once. |
| V5.1.2 | L1 | Met | Verify that frameworks protect against mass parameter assignment attacks, or that the application has countermeasures to protect against unsafe parameter assignment, such as marking fields private or similar. | Handlers pick named fields; nothing is bound wholesale from a request. |
| V5.1.3 | L1 | Met | Verify that all input (HTML form fields, REST requests, URL parameters, HTTP headers, cookies, batch files, RSS feeds, etc) is validated using positive validation (allow lists). | Fingerprints, ids, emails, domains, URLs and keys are matched against fixed patterns; text is cleaned and length limited. |
| V5.1.4 | L1 | Partly | Verify that structured data is strongly typed and validated against a defined schema including allowed characters, length and pattern (e.g. credit card numbers, e-mail addresses, telephone numbers, or validating that two related fields are reasonable, such as checking that suburb and zip/postcode match). | Types and lengths are checked in code and described in OpenAPI; there is no runtime schema validator. |
| V5.1.5 | L1 | Not applicable | Verify that URL redirects and forwards only allow destinations which appear on an allow list, or show a warning when redirecting to potentially untrusted content. | The service does no redirects. |
| V5.2.1 | L1 | Not applicable | Verify that all untrusted HTML input from WYSIWYG editors or similar is properly sanitized with an HTML sanitizer library or framework feature. | No HTML input is accepted. |
| V5.2.2 | L1 | Met | Verify that unstructured data is sanitized to enforce safety measures such as allowed characters and length. | cleanText strips control characters and limits length on every free text field. |
| V5.2.3 | L1 | Met | Verify that the application sanitizes user input before passing to mail systems to protect against SMTP or IMAP injection. | Addresses are validated; the email subject and body are fixed text plus the code. |
| V5.2.4 | L1 | Met | Verify that the application avoids the use of eval() or other dynamic code execution features. Where there is no alternative, any user input being included must be sanitized or sandboxed before being executed. | No eval or dynamic code. |
| V5.2.5 | L1 | Not applicable | Verify that the application protects against template injection attacks by ensuring that any user input being included is sanitized or sandboxed. | No templates. |
| V5.2.6 | L1 | Met | Verify that the application protects against SSRF attacks, by validating or sanitizing untrusted data or HTTP file metadata, such as filenames and URL input fields, and uses allow lists of protocols, domains, paths and ports. | Webhook URLs must be public https hosts on port 443; other upstreams are fixed. |
| V5.2.7 | L1 | Met | Verify that the application sanitizes, disables, or sandboxes user-supplied Scalable Vector Graphics (SVG) scriptable content, especially as they relate to XSS resulting from inline scripts, and foreignObject. | No user supplied SVG. The badge is generated and escaped, with its own restrictive CSP. |
| V5.2.8 | L1 | Not applicable | Verify that the application sanitizes, disables, or sandboxes user-supplied scriptable or expression template language content, such as Markdown, CSS or XSL stylesheets, BBCode, or similar. | No user supplied template languages. |
| V5.3.1 | L1 | Met | Verify that output encoding is relevant for the interpreter and context required. For example, use encoders specifically for HTML values, HTML attributes, JavaScript, URL parameters, HTTP headers, SMTP, and others as the context requires, especially from untrusted inputs (e.g. names with Unicode or apostrophes, such as ねこ or O'Hara). | The page uses textContent; strict CSP (no inline script) backs it up. axe found no issues. |
| V5.3.2 | L1 | Met | Verify that output encoding preserves the user's chosen character set and locale, such that any Unicode character point is valid and safely handled. | The page uses textContent; strict CSP (no inline script) backs it up. axe found no issues. |
| V5.3.3 | L1 | Met | Verify that context-aware, preferably automated - or at worst, manual - output escaping protects against reflected, stored, and DOM based XSS. | The page uses textContent; strict CSP (no inline script) backs it up. axe found no issues. |
| V5.3.4 | L1 | Met | Verify that data selection or database queries (e.g. SQL, HQL, ORM, NoSQL) use parameterized queries, ORMs, entity frameworks, or are otherwise protected from database injection attacks. | Every D1 statement is prepared and bound. |
| V5.3.5 | L1 | Not applicable | Verify that where parameterized or safer mechanisms are not present, context-specific output encoding is used to protect against injection attacks, such as the use of SQL escaping to protect against SQL injection. ([C3, C4](https://owasp.org/www-project-proactive-controls/#div-numbering)) | Parameterised queries are used everywhere. |
| V5.3.6 | L1 | Met | Verify that the application protects against JSON injection attacks, JSON eval attacks, and JavaScript expression evaluation. | JSON.parse only. |
| V5.3.7 | L1 | Not applicable | Verify that the application protects against LDAP injection vulnerabilities, or that specific security controls to prevent LDAP injection have been implemented. | No LDAP, operating system commands, file inclusion or XML. |
| V5.3.8 | L1 | Not applicable | Verify that the application protects against OS command injection and that operating system calls use parameterized OS queries or use contextual command line output encoding. | No LDAP, operating system commands, file inclusion or XML. |
| V5.3.9 | L1 | Not applicable | Verify that the application protects against Local File Inclusion (LFI) or Remote File Inclusion (RFI) attacks. | No LDAP, operating system commands, file inclusion or XML. |
| V5.3.10 | L1 | Not applicable | Verify that the application protects against XPath injection or XML injection attacks. | No LDAP, operating system commands, file inclusion or XML. |
| V5.4.1 | L2 | Not applicable | Verify that the application uses memory-safe string, safer memory copy and pointer arithmetic to detect or prevent stack, buffer, or heap overflows. | JavaScript is memory safe. |
| V5.4.2 | L2 | Not applicable | Verify that format strings do not take potentially hostile input, and are constant. | JavaScript is memory safe. |
| V5.4.3 | L2 | Not applicable | Verify that sign, range, and input validation techniques are used to prevent integer overflows. | JavaScript is memory safe. |
| V5.5.1 | L1 | Met | Verify that serialized objects use integrity checks or are encrypted to prevent hostile object creation or data tampering. | Seals are signed; nothing else is serialized across the boundary. |
| V5.5.2 | L1 | Not applicable | Verify that the application correctly restricts XML parsers to only use the most restrictive configuration possible and to ensure that unsafe features such as resolving external entities are disabled to prevent XML eXternal Entity (XXE) attacks. | No XML parser. |
| V5.5.3 | L1 | Met | Verify that deserialization of untrusted data is avoided or is protected in both custom code and third-party libraries (such as JSON, XML and YAML parsers). | JSON only, parsed with JSON.parse. |
| V5.5.4 | L1 | Met | Verify that when parsing JSON in browsers or JavaScript-based backends, JSON.parse is used to parse the JSON document. Do not use eval() to parse JSON. | JSON only, parsed with JSON.parse. |

### V6 Stored Cryptography

| Id | Level | Verdict | Requirement | How |
|---|---|---|---|---|
| V6.1.1 | L2 | Partly | Verify that regulated private data is stored encrypted while at rest, such as Personally Identifiable Information (PII), sensitive personal information, or data assessed likely to be subject to EU's GDPR. | D1 is encrypted at rest by Cloudflare. Only a partly hidden email address is stored; the full address is not. |
| V6.1.2 | L2 | Not applicable | Verify that regulated health data is stored encrypted while at rest, such as medical records, medical device details, or de-anonymized research records. | No health or financial data. |
| V6.1.3 | L2 | Not applicable | Verify that regulated financial data is stored encrypted while at rest, such as financial accounts, defaults or credit history, tax records, pay history, beneficiaries, or de-anonymized market or research records. | No health or financial data. |
| V6.2.1 | L1 | Met | Verify that all cryptographic modules fail securely, and errors are handled in a way that does not enable Padding Oracle attacks. | Verification failures return a generic result; no padding or similar oracles. |
| V6.2.2 | L2 | Met | Verify that industry proven or government approved cryptographic algorithms, modes, and libraries are used, instead of custom coded cryptography. | Ed25519, SHA 256, HMAC SHA 256 through WebCrypto. |
| V6.2.3 | L2 | Not applicable | Verify that encryption initialization vector, cipher configuration, and block modes are configured securely using the latest advice. | Nothing is encrypted. |
| V6.2.4 | L2 | Partly | Verify that random number, encryption or hashing algorithms, key lengths, rounds, ciphers or modes, can be reconfigured, upgraded, or swapped at any time, to protect against cryptographic breaks. | Seals name their key id and algorithm, so algorithms and keys can change; there is no runtime switch. |
| V6.2.5 | L2 | Not applicable | Verify that known insecure block modes (i.e. ECB, etc.), padding modes (i.e. PKCS#1 v1.5, etc.), ciphers with small block sizes (i.e. Triple-DES, Blowfish, etc.), and weak hashing algorithms (i.e. MD5, SHA1, etc.) are not used unless required for backwards compatibility. | Nothing is encrypted. |
| V6.2.6 | L2 | Not applicable | Verify that nonces, initialization vectors, and other single use numbers must not be used more than once with a given encryption key. The method of generation must be appropriate for the algorithm being used. | Nothing is encrypted. |
| V6.2.7 | L3 | Not applicable | Verify that encrypted data is authenticated via signatures, authenticated cipher modes, or HMAC to ensure that ciphertext is not altered by an unauthorized party. | Nothing is encrypted. |
| V6.2.8 | L3 | Met | Verify that all cryptographic operations are constant-time, with no 'short-circuit' operations in comparisons, calculations, or returns, to avoid leaking information. | Secret comparisons are constant time (safeEq and the product key digest compare). |
| V6.3.1 | L2 | Met | Verify that all random numbers, random file names, random GUIDs, and random strings are generated using the cryptographic module's approved cryptographically secure random number generator when these random values are intended to be not guessable by an attacker. | All randomness is crypto.getRandomValues. |
| V6.3.2 | L2 | Not applicable | Verify that random GUIDs are created using the GUID v4 algorithm, and a Cryptographically-secure Pseudo-random Number Generator (CSPRNG). GUIDs created using other pseudo-random number generators may be predictable. | No GUIDs. |
| V6.3.3 | L3 | Met | Verify that random numbers are created with proper entropy even when the application is under heavy load, or that the application degrades gracefully in such circumstances. | The platform CSPRNG does not degrade under load. |
| V6.4.1 | L2 | Partly | Verify that a secrets management solution such as a key vault is used to securely create, store, control access to and destroy secrets. | Secrets are Worker secrets. There is no separate key vault. |
| V6.4.2 | L2 | Partly | Verify that key material is not exposed to the application but instead uses an isolated security module like a vault for cryptographic operations. | The signing key is a non extractable key inside the isolate; it is not in a hardware module. |

### V7 Error Handling and Logging

| Id | Level | Verdict | Requirement | How |
|---|---|---|---|---|
| V7.1.1 | L1 | Met | Verify that the application does not log credentials or payment details. Session tokens should only be stored in logs in an irreversible, hashed form. ([C9, C10](https://owasp.org/www-project-proactive-controls/#div-numbering)) | logEvent never receives codes, keys, cookies or full email addresses. |
| V7.1.2 | L1 | Met | Verify that the application does not log other sensitive data as defined under local privacy laws or relevant security policy. | Account ids are hashes; no personal data in logs. |
| V7.1.3 | L2 | Partly | Verify that the application logs security relevant events including successful and failed authentication events, access control failures, deserialization failures and input validation failures. ([C5, C7](https://owasp.org/www-project-proactive-controls/#div-numbering)) | Sign ins, failures, lockouts, sign outs, key creation, account deletion and errors are logged. Individual access control denials are not. |
| V7.1.4 | L2 | Partly | Verify that each log event includes necessary information that would allow for a detailed investigation of the timeline when an event happens. | Events carry a type and the account hash; Cloudflare adds the time and request. There is no separate correlation id. |
| V7.2.1 | L2 | Met | Verify that all authentication decisions are logged, without storing sensitive session tokens or passwords. This should include requests with relevant metadata needed for security investigations. | All authentication decisions are logged without secrets. |
| V7.2.2 | L2 | Partly | Verify that all access control decisions can be logged and all failed decisions are logged. This should include requests with relevant metadata needed for security investigations. | Failed access control decisions are returned (401, 403, 404) but not individually logged. |
| V7.3.1 | L2 | Met | Verify that all logging components appropriately encode data to prevent log injection. | Logs are JSON encoded, so input cannot forge a line. |
| V7.3.3 | L2 | Met | Verify that security logs are protected from unauthorized access and modification. | Logs are in Cloudflare, behind account access control. |
| V7.3.4 | L2 | Met | Verify that time sources are synchronized to the correct time and time zone. Strongly consider logging only in UTC if systems are global to assist with post-incident forensic analysis. | Times are UTC. |
| V7.4.1 | L1 | Met | Verify that a generic message is shown when an unexpected or security sensitive error occurs, potentially with a unique ID which support personnel can use to investigate. | A last resort handler returns a generic message and logs the detail. |
| V7.4.2 | L2 | Met | Verify that exception handling (or a functional equivalent) is used across the codebase to account for expected and unexpected error conditions. | A last resort handler returns a generic message and logs the detail. |
| V7.4.3 | L2 | Met | Verify that a "last resort" error handler is defined which will catch all unhandled exceptions. | A last resort handler returns a generic message and logs the detail. |

### V8 Data Protection

| Id | Level | Verdict | Requirement | How |
|---|---|---|---|---|
| V8.1.1 | L2 | Met | Verify the application protects sensitive data from being cached in server components such as load balancers and application caches. | API answers are no-store and nothing private is cached on servers. |
| V8.1.2 | L2 | Met | Verify that all cached or temporary copies of sensitive data stored on the server are protected from unauthorized access or purged/invalidated after the authorized user accesses the sensitive data. | API answers are no-store and nothing private is cached on servers. |
| V8.1.3 | L2 | Met | Verify the application minimizes the number of parameters in a request, such as hidden fields, Ajax variables, cookies and header values. | Requests carry only what the action needs. |
| V8.1.4 | L2 | Partly | Verify the application can detect and alert on abnormal numbers of requests, such as by IP, user, total per hour or day, or whatever makes sense for the application. | Rate limits stop floods. Alerting is by Cloudflare Notifications and the status monitor, not a custom detector. |
| V8.1.5 | L3 | Partly | Verify that regular backups of important data are performed and that test restoration of data is performed. | D1 Time Travel gives 30 days of restore points. A test restore has not been done. |
| V8.1.6 | L3 | Partly | Verify that backups are stored securely to prevent data from being stolen or corrupted. | Cloudflare manages D1. Exports of the log should be kept by you somewhere else (docs/operations.md). |
| V8.2.1 | L1 | Met | Verify the application sets sufficient anti-caching headers so that sensitive data is not cached in modern browsers. | no-store on API answers; static pages are public. |
| V8.2.2 | L1 | Met | Verify that data stored in browser storage (such as localStorage, sessionStorage, IndexedDB, or cookies) does not contain sensitive data. | Nothing is kept in browser storage. |
| V8.2.3 | L1 | Met | Verify that authenticated data is cleared from client storage, such as the browser DOM, after the client or session is terminated. | Signing out clears the account views and any key or secret shown once. |
| V8.3.1 | L1 | Met | Verify that sensitive data is sent to the server in the HTTP message body or headers, and that query string parameters from any HTTP verb do not contain sensitive data. | Sensitive values travel in bodies or headers. Seal ids and fingerprints in URLs are public by design. |
| V8.3.2 | L1 | Met | Verify that users have a method to remove or export their data on demand. | People can download their data (/v1/export) and delete their account. |
| V8.3.3 | L1 | Met | Verify that users are provided clear language regarding collection and use of supplied personal information and that users have provided opt-in consent for the use of that data before it is used in any way. | The privacy page says what is collected and why. |
| V8.3.4 | L1 | Partly | Verify that all sensitive data created and processed by the application has been identified, and ensure that a policy is in place on how to deal with sensitive data. | Inventory is in the privacy page and docs/architecture.md; no formal protection level scheme. |
| V8.3.5 | L2 | Not applicable | Verify accessing sensitive data is audited (without logging the sensitive data itself), if the data is collected under relevant data protection directives or where logging of access is required. | The service does not read sensitive data on behalf of staff, so there is nothing to audit. |
| V8.3.6 | L2 | Not applicable | Verify that sensitive information contained in memory is overwritten as soon as it is no longer required to mitigate memory dumping attacks, using zeroes or random data. | JavaScript does not allow overwriting memory. |
| V8.3.7 | L2 | Partly | Verify that sensitive or private information that is required to be encrypted, is encrypted using approved algorithms that provide both confidentiality and integrity. | No application level encryption; relies on Cloudflare encryption at rest. |
| V8.3.8 | L2 | Partly | Verify that sensitive personal information is subject to data retention classification, such that old or out of date data is deleted automatically, on a schedule, or as the situation requires. | Codes and counters expire; seals and the log are kept by design (stated in the Terms and privacy page). |

### V9 Communication

| Id | Level | Verdict | Requirement | How |
|---|---|---|---|---|
| V9.1.1 | L1 | Met | Verify that TLS is used for all client connectivity, and does not fall back to insecure or unencrypted communications. | HTTPS only, HSTS with includeSubDomains. |
| V9.1.2 | L1 | Partly | Verify using up to date TLS testing tools that only strong cipher suites are enabled, with the strongest cipher suites set as preferred. | Cloudflare manages cipher suites and protocol versions. Set the minimum TLS version to 1.2 in the dashboard and run an SSL Labs test after deploy. |
| V9.1.3 | L1 | Partly | Verify that only the latest recommended versions of the TLS protocol are enabled, such as TLS 1.2 and TLS 1.3. The latest version of the TLS protocol should be the preferred option. | Cloudflare manages cipher suites and protocol versions. Set the minimum TLS version to 1.2 in the dashboard and run an SSL Labs test after deploy. |
| V9.2.1 | L2 | Met | Verify that connections to and from the server use trusted TLS certificates. Where internally generated or self-signed certificates are used, the server must be configured to only trust specific internal CAs and specific self-signed certificates. All others should be rejected. | Outbound connections verify certificates (platform default). |
| V9.2.2 | L2 | Partly | Verify that encrypted communications such as TLS is used for all inbound and outbound connections, including for management ports, monitoring, authentication, API, or web service calls, database, cloud, serverless, mainframe, external, and partner connections. The server must not fall back to insecure or unencrypted protocols. | DigiCert's time stamp server does not answer on https, so that one request is plain http. It carries only a digest, and the answer is a signed token that readers verify. |
| V9.2.3 | L2 | Met | Verify that all encrypted connections to external systems that involve sensitive information or functions are authenticated. | Outbound connections verify certificates (platform default). |
| V9.2.4 | L2 | Met | Verify that proper certification revocation, such as Online Certificate Status Protocol (OCSP) Stapling, is enabled and configured. | Handled by Cloudflare. |
| V9.2.5 | L3 | Met | Verify that backend TLS connection failures are logged. | Failed outbound calls (time stamp, calendars, witnesses, webhooks) are logged. |

### V10 Malicious Code

| Id | Level | Verdict | Requirement | How |
|---|---|---|---|---|
| V10.1.1 | L3 | Partly | Verify that a code analysis tool is in use that can detect potentially malicious code, such as time functions, unsafe file operations and network connections. | Scorecard runs; no dedicated static analysis (for example CodeQL) yet. |
| V10.2.1 | L2 | Met | Verify that the application source code and third party libraries do not contain unauthorized phone home or data collection capabilities. Where such functionality exists, obtain the user's permission for it to operate before collecting any data. | No phone home. The only third parties are the ones listed in docs/architecture.md and the privacy page. |
| V10.2.2 | L2 | Not applicable | Verify that the application does not ask for unnecessary or excessive permissions to privacy related features or sensors, such as contacts, cameras, microphones, or location. | No device permissions are requested. |
| V10.2.3 | L3 | Partly | Verify that the application source code and third party libraries do not contain back doors, such as hard-coded or additional undocumented accounts or keys, code obfuscation, undocumented binary blobs, rootkits, or anti-debugging, insecure debugging features, or otherwise out of date, insecure, or hidden functionality that could be used maliciously if discovered. | The code base is small and has been read in full; there is no automated scan for back doors or time bombs. |
| V10.2.4 | L3 | Partly | Verify that the application source code and third party libraries do not contain time bombs by searching for date and time related functions. | The code base is small and has been read in full; there is no automated scan for back doors or time bombs. |
| V10.2.5 | L3 | Partly | Verify that the application source code and third party libraries do not contain malicious code, such as salami attacks, logic bypasses, or logic bombs. | The code base is small and has been read in full; there is no automated scan for back doors or time bombs. |
| V10.2.6 | L3 | Partly | Verify that the application source code and third party libraries do not contain Easter eggs or any other potentially unwanted functionality. | The code base is small and has been read in full; there is no automated scan for back doors or time bombs. |
| V10.3.1 | L1 | Not applicable | Verify that if the application has a client or server auto-update feature, updates should be obtained over secure channels and digitally signed. The update code must validate the digital signature of the update before installing or executing the update. | No auto update feature. |
| V10.3.2 | L1 | Met | Verify that the application employs integrity protections, such as code signing or subresource integrity. The application must not load or execute code from untrusted sources, such as loading includes, modules, plugins, code, or libraries from untrusted sources or the Internet. | All scripts are served from this site (pdf-lib and the QR library are vendored), so there is nothing external to pin with SRI. CSP script-src is self. |
| V10.3.3 | L1 | Met | Verify that the application has protection from subdomain takeovers if the application relies upon DNS entries or DNS subdomains, such as expired domain names, out of date DNS pointers or CNAMEs, expired projects at public source code repos, or transient cloud APIs, serverless functions, or storage buckets (*autogen-bucket-id*.cloud.example.com) or similar. Protections can include ensuring that DNS names used by applications are regularly checked for expiry or change. | The seal subdomain points to this Worker only; no dangling DNS entries. |

### V11 Business Logic

| Id | Level | Verdict | Requirement | How |
|---|---|---|---|---|
| V11.1.1 | L1 | Met | Verify that the application will only process business logic flows for the same user in sequential step order and without skipping steps. | A reserved id must be reserved by the same account, is single use, and expires in an hour. |
| V11.1.2 | L1 | Met | Verify that the application will only process business logic flows with all steps being processed in realistic human time, i.e. transactions are not submitted too quickly. | A reserved id must be reserved by the same account, is single use, and expires in an hour. |
| V11.1.3 | L1 | Met | Verify the application has appropriate limits for specific business actions or transactions which are correctly enforced on a per user basis. | Daily limits per account and product, batch size, key and webhook counts, body sizes; all tested. |
| V11.1.4 | L1 | Met | Verify that the application has anti-automation controls to protect against excessive calls such as mass data exfiltration, business logic requests, file uploads or denial of service attacks. | Daily limits per account and product, batch size, key and webhook counts, body sizes; all tested. |
| V11.1.5 | L1 | Met | Verify the application has business logic limits or validation to protect against likely business risks or threats, identified using threat modeling or similar methodologies. | Daily limits per account and product, batch size, key and webhook counts, body sizes; all tested. |
| V11.1.6 | L2 | Met | Verify that the application does not suffer from "Time Of Check to Time Of Use" (TOCTOU) issues or other race conditions for sensitive operations. | Counters are atomic upserts; the log append retries on conflict; a reserved id used twice fails on a unique key. |
| V11.1.7 | L2 | Partly | Verify that the application monitors for unusual events or activity from a business logic perspective. For example, attempts to perform actions out of order or actions which a normal user would never attempt. | The status page and monitor show health; there is no detector for unusual business activity. |
| V11.1.8 | L2 | Partly | Verify that the application has configurable alerting when automated attacks or unusual activity is detected. | The status page and monitor show health; there is no detector for unusual business activity. |

### V12 Files and Resources

| Id | Level | Verdict | Requirement | How |
|---|---|---|---|---|
| V12.1.1 | L1 | Met | Verify that the application will not accept large files that could fill up storage or cause a denial of service. | The service accepts no file uploads; request bodies are capped at 64 KB (1 MB for batches). |
| V12.1.2 | L2 | Not applicable | Verify that the application checks compressed files (e.g. zip, gz, docx, odt) against maximum allowed uncompressed size and against maximum number of files before uncompressing the file. | Files are read in the browser and never reach the service. |
| V12.1.3 | L2 | Not applicable | Verify that a file size quota and maximum number of files per user is enforced to ensure that a single user cannot fill up the storage with too many files, or excessively large files. | Files are read in the browser and never reach the service. |
| V12.2.1 | L2 | Not applicable | Verify that files obtained from untrusted sources are validated to be of expected type based on the file's content. | Files are read in the browser and never reach the service. |
| V12.3.1 | L1 | Not applicable | Verify that user-submitted filename metadata is not used directly by system or framework filesystems and that a URL API is used to protect against path traversal. | Files are read in the browser and never reach the service. |
| V12.3.2 | L1 | Not applicable | Verify that user-submitted filename metadata is validated or ignored to prevent the disclosure, creation, updating or removal of local files (LFI). | Files are read in the browser and never reach the service. |
| V12.3.3 | L1 | Not applicable | Verify that user-submitted filename metadata is validated or ignored to prevent the disclosure or execution of remote files via Remote File Inclusion (RFI) or Server-side Request Forgery (SSRF) attacks. | Files are read in the browser and never reach the service. |
| V12.3.4 | L1 | Not applicable | Verify that the application protects against Reflective File Download (RFD) by validating or ignoring user-submitted filenames in a JSON, JSONP, or URL parameter, the response Content-Type header should be set to text/plain, and the Content-Disposition header should have a fixed filename. | Files are read in the browser and never reach the service. |
| V12.3.5 | L1 | Not applicable | Verify that untrusted file metadata is not used directly with system API or libraries, to protect against OS command injection. | Files are read in the browser and never reach the service. |
| V12.3.6 | L2 | Not applicable | Verify that the application does not include and execute functionality from untrusted sources, such as unverified content distribution networks, JavaScript libraries, node npm libraries, or server-side DLLs. | Files are read in the browser and never reach the service. |
| V12.4.1 | L1 | Not applicable | Verify that files obtained from untrusted sources are stored outside the web root, with limited permissions. | Files are read in the browser and never reach the service. |
| V12.4.2 | L1 | Not applicable | Verify that files obtained from untrusted sources are scanned by antivirus scanners to prevent upload and serving of known malicious content. | Files are read in the browser and never reach the service. |
| V12.5.1 | L1 | Not applicable | Verify that the web tier is configured to serve only files with specific file extensions to prevent unintentional information and source code leakage. For example, backup files (e.g. .bak), temporary working files (e.g. .swp), compressed files (.zip, .tar.gz, etc) and other extensions commonly used by editors should be blocked unless required. | Files are read in the browser and never reach the service. |
| V12.5.2 | L1 | Not applicable | Verify that direct requests to uploaded files will never be executed as HTML/JavaScript content. | Files are read in the browser and never reach the service. |
| V12.6.1 | L1 | Not applicable | Verify that the web or application server is configured with an allow list of resources or systems to which the server can send requests or load data/files from. | Files are read in the browser and never reach the service. |

### V13 API and Web Service

| Id | Level | Verdict | Requirement | How |
|---|---|---|---|---|
| V13.1.1 | L1 | Met | Verify that all application components use the same encodings and parsers to avoid parsing attacks that exploit different URI or file parsing behavior that could be used in SSRF and RFI attacks. | One JSON encoding throughout. |
| V13.1.3 | L1 | Met | Verify API URLs do not expose sensitive information, such as the API key, session tokens etc. | No keys or tokens in URLs (they are in headers or cookies). |
| V13.1.4 | L2 | Met | Verify that authorization decisions are made at both the URI, enforced by programmatic or declarative security at the controller or router, and at the resource level, enforced by model-based permissions. | Each route checks its own authorisation. |
| V13.1.5 | L2 | Met | Verify that requests containing unexpected or missing content types are rejected with appropriate headers (HTTP response status 406 Unacceptable or 415 Unsupported Media Type). | A missing or wrong Content-Type on a write is refused. |
| V13.2.1 | L1 | Met | Verify that enabled RESTful HTTP methods are a valid choice for the user or action, such as preventing normal users using DELETE or PUT on protected API or resources. | Each route accepts only the methods it uses (405 otherwise). |
| V13.2.2 | L1 | Partly | Verify that JSON schema validation is in place and verified before accepting input. | Validation is in code and described in the OpenAPI document, which has its own test; no runtime schema validation. |
| V13.2.3 | L1 | Met | Verify that RESTful web services that utilize cookies are protected from Cross-Site Request Forgery via the use of at least one or more of the following: double submit cookie pattern, CSRF nonces, or Origin request header checks. | Cookie authenticated writes need SameSite, JSON and a same site Origin. |
| V13.2.5 | L2 | Met | Verify that REST services explicitly check the incoming Content-Type to be the expected one, such as application/xml or application/json. | application/json is required on every write. |
| V13.2.6 | L2 | Met | Verify that the message headers and payload are trustworthy and not modified in transit. Requiring strong encryption for transport (TLS only) may be sufficient in many cases as it provides both confidentiality and integrity protection. Per-message digital signatures can provide additional assurance on top of the transport protections for high-security applications but bring with them additional complexity and risks to weigh against the benefits. | TLS protects headers and bodies in transit. |
| V13.3.1 | L1 | Not applicable | Verify that XSD schema validation takes place to ensure a properly formed XML document, followed by validation of each input field before any processing of that data takes place. | No SOAP, XML or GraphQL. |
| V13.3.2 | L2 | Not applicable | Verify that the message payload is signed using WS-Security to ensure reliable transport between client and service. | No SOAP, XML or GraphQL. |
| V13.4.1 | L2 | Not applicable | Verify that a query allow list or a combination of depth limiting and amount limiting is used to prevent GraphQL or data layer expression Denial of Service (DoS) as a result of expensive, nested queries. For more advanced scenarios, query cost analysis should be used. | No SOAP, XML or GraphQL. |
| V13.4.2 | L2 | Not applicable | Verify that GraphQL or other data layer authorization logic should be implemented at the business logic layer instead of the GraphQL layer. | No SOAP, XML or GraphQL. |

### V14 Configuration

| Id | Level | Verdict | Requirement | How |
|---|---|---|---|---|
| V14.1.1 | L2 | Partly | Verify that the application build and deployment processes are performed in a secure and repeatable way, such as CI / CD automation, automated configuration management, and automated deployment scripts. | Builds are repeatable (wrangler and the repository) but not automated end to end. |
| V14.1.2 | L2 | Not applicable | Verify that compiler flags are configured to enable all available buffer overflow protections and warnings, including stack randomization, data execution prevention, and to break the build if an unsafe pointer, memory, format string, integer, or string operations are found. | No compiled code. |
| V14.1.3 | L2 | Met | Verify that server configuration is hardened as per the recommendations of the application server and frameworks in use. | The runtime is managed and hardened by Cloudflare; the Worker config is in wrangler.jsonc. |
| V14.1.4 | L2 | Met | Verify that the application, configuration, and all dependencies can be re-deployed using automated deployment scripts, built from a documented and tested runbook in a reasonable time, or restored from backups in a timely fashion. | The Worker, its configuration and its assets are redeployed from the repository with one command. |
| V14.1.5 | L3 | Partly | Verify that authorized administrators can verify the integrity of all security-relevant configurations to detect tampering. | Deployed configuration can be compared with wrangler.jsonc and keys.json in the repository; there is no automated drift check. |
| V14.2.1 | L1 | Met | Verify that all components are up to date, preferably using a dependency checker during build or compile time. | Dependabot and npm audit. Open findings are in development tools only (wrangler, ws). |
| V14.2.2 | L1 | Met | Verify that all unneeded features, documentation, sample applications and configurations are removed. | Nothing unneeded is deployed (.assetsignore and a small repository). |
| V14.2.3 | L1 | Met | Verify that if application assets, such as JavaScript libraries, CSS or web fonts, are hosted externally on a Content Delivery Network (CDN) or external provider, Subresource Integrity (SRI) is used to validate the integrity of the asset. | No assets are loaded from a CDN. |
| V14.2.4 | L2 | Met | Verify that third party components come from pre-defined, trusted and continually maintained repositories. | Dependencies come from npm; the repository is on GitHub. |
| V14.2.5 | L2 | Met | Verify that a Software Bill of Materials (SBOM) is maintained of all third party libraries in use. | docs/sbom.cdx.json (CycloneDX), regenerated by npm run sbom. |
| V14.2.6 | L2 | Not applicable | Verify that the attack surface is reduced by sandboxing or encapsulating third party libraries to expose only the required behaviour into the application. | Third party libraries are few, vendored and not exposed beyond their use. |
| V14.3.2 | L1 | Met | Verify that web or application server and application framework debug modes are disabled in production to eliminate debug features, developer consoles, and unintended security disclosures. | No debug mode in production; DEBUG_METRICS and MAIL_MOCK are test only. |
| V14.3.3 | L1 | Met | Verify that the HTTP headers or any part of the HTTP response do not expose detailed version information of system components. | No version information in responses. |
| V14.4.1 | L1 | Met | Verify that every HTTP response contains a Content-Type header. Also specify a safe character set (e.g., UTF-8, ISO-8859-1) if the content types are text/*, /+xml and application/xml. Content must match with the provided Content-Type header. | Every response has a Content-Type. |
| V14.4.2 | L1 | Met | Verify that all API responses contain a Content-Disposition: attachment; filename="api.json" header (or other appropriate filename for the content type). | API answers carry Content-Disposition: attachment; filename="api.json". |
| V14.4.3 | L1 | Met | Verify that a Content Security Policy (CSP) response header is in place that helps mitigate impact for XSS attacks like HTML, DOM, JSON, and JavaScript injection vulnerabilities. | A strict CSP on pages (script-src self) and default-src none on API answers. |
| V14.4.4 | L1 | Met | Verify that all responses contain a X-Content-Type-Options: nosniff header. | nosniff, HSTS with includeSubDomains, Referrer-Policy no-referrer, X-Frame-Options DENY and frame-ancestors none on every response. |
| V14.4.5 | L1 | Met | Verify that a Strict-Transport-Security header is included on all responses and for all subdomains, such as Strict-Transport-Security: max-age=15724800; includeSubdomains. | nosniff, HSTS with includeSubDomains, Referrer-Policy no-referrer, X-Frame-Options DENY and frame-ancestors none on every response. |
| V14.4.6 | L1 | Met | Verify that a suitable Referrer-Policy header is included to avoid exposing sensitive information in the URL through the Referer header to untrusted parties. | nosniff, HSTS with includeSubDomains, Referrer-Policy no-referrer, X-Frame-Options DENY and frame-ancestors none on every response. |
| V14.4.7 | L1 | Met | Verify that the content of a web application cannot be embedded in a third-party site by default and that embedding of the exact resources is only allowed where necessary by using suitable Content-Security-Policy: frame-ancestors and X-Frame-Options response headers. | nosniff, HSTS with includeSubDomains, Referrer-Policy no-referrer, X-Frame-Options DENY and frame-ancestors none on every response. |
| V14.5.1 | L1 | Met | Verify that the application server only accepts the HTTP methods in use by the application/API, including pre-flight OPTIONS, and logs/alerts on any requests that are not valid for the application context. | Only the methods in use are accepted; CORS pre flight only on public read routes. |
| V14.5.2 | L1 | Met | Verify that the supplied Origin header is not used for authentication or access control decisions, as the Origin header can easily be changed by an attacker. | Origin is used only as an extra CSRF check on cookie writes, never to authenticate. |
| V14.5.3 | L1 | Partly | Verify that the Cross-Origin Resource Sharing (CORS) Access-Control-Allow-Origin header uses a strict allow list of trusted domains and subdomains to match against and does not support the "null" origin. | Public read only routes answer Access-Control-Allow-Origin: *, with no credentials. There is no allow list. |
| V14.5.4 | L2 | Not applicable | Verify that HTTP headers added by a trusted proxy or SSO devices, such as a bearer token, are authenticated by the application. | No trusted proxy headers are used for authentication. |

