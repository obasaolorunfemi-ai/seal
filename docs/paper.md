# Seal: A Signed, Logged and Anchored Record That a File Existed, and a Plan for Signatures That May Not Last

**Authors:** Obasa Olorunfemi, MBA; Precious Olusegun, PhD

**Affiliation:** Extrafemi Research

*Extrafemi Research Paper No. 26-013. Technical report, version 1.0, December 2026. It describes Seal as deployed and as in its repository in December 2026. The project is funded by Extrafemi via Extrafemi Labs and Extrafemi Research.*

## Abstract

**Background.** Work produced with the help of a language model raises a plain question for the person who receives it: is this the file that was produced, who put their name to it, and when? Digital signatures answer part of that, but the usual arrangements ask the signer to hold a certificate, ask the verifier to trust the signer's software, and rest on signature algorithms that a large quantum computer would break.

**Problem.** A registry that anyone with an email account can use, and that products can use to seal their own documents, has to solve five problems at once: seal a file without ever receiving it, make the seal checkable without the registry, make the registry's history impossible to rewrite quietly, avoid becoming a way to lend false legitimacy to bad files, and keep its evidence meaningful if its signature algorithm is one day broken.

**Approach.** We present Seal. A seal is a compact JSON Web Signature over a canonical payload that carries the SHA 256 fingerprint of a file, made in the sealer's browser so that the file never arrives. For a PDF, the seal is appended as an incremental update after the last byte, so any change to the original shows. Every seal is a leaf in an append only Merkle log built as in Certificate Transparency, whose signed daily checkpoints are time stamped by three authorities, committed to Bitcoin through OpenTimestamps, and offered to independent witnesses. An optional second signature from `ML-DSA-65`, a signature on each checkpoint from `SLH-DSA-SHA2-128f`, and a break date rule extend the evidence past a failure of the classical algorithm: after a declared date, a seal that lacks a post quantum signature is trusted only if the registry shows that a Bitcoin confirmed checkpoint covered it earlier. Libraries in JavaScript, Python and Go check seals without contacting the registry.

**Results.** The offline test suite runs 236 checks without failure; the Python library passes its 7 tests and the Go library its tests, all against test vectors produced by the JavaScript library. Standards based pieces were checked against independent implementations where one exists: the signatures against `jose`, the time stamp request against OpenSSL, the PDF time stamp against OpenSSL on four PDF makers, and, according to the repository's standards table, the Merkle proofs against a reference tree (a test that needs a running Worker, which we did not rerun). Measured on a laptop, an `ML-DSA-65` signature takes 4.5 ms and adds about 3.3 KB to a seal, and an `SLH-DSA-SHA2-128f` signature takes 40 ms; on the free plan of the platform that hosts the registry, sealing already approaches the CPU limit and is estimated, by measurement of database writes, at 7,000 to 10,000 seals a day. A line by line self assessment against all 278 applicable requirements of OWASP ASVS 4.0.3 marks none as not met and 51 as partly met; it has not been independently verified and there has been no penetration test.

**Conclusion.** A seal is evidence that a file is byte for byte what was sealed, by whom, and when. It is not evidence that the file is true, that the sealer wrote it, or that a person did and a model did not. Its main open problems are that identity rests on email, that the log's value depends on witnesses run by other organisations that do not yet exist, that the signing keys are not in hardware, and that the post quantum measures are switches that cost more than the free plan allows.

**Keywords:** digital signatures, transparency logs, time stamping, provenance, post quantum cryptography, PDF, verifiable credentials, research integrity

## 1 Introduction

A student hands in an essay. A consultant sends a report. A researcher shares a record of how an argument was built with the help of a language model. In each case the person who receives the file has the same three questions: is this the file that was meant, who stands behind it, and when did it exist? A model does not change the questions, and it raises their stakes, because text that looks finished is cheap and its origin is hard to read from the text itself. The accompanying report on Chisel (Olorunfemi & Olusegun, 2026b) describes why a score of whether text was machine written is a poor answer to the question of origin. Seal addresses a different and narrower question, one that can be answered with evidence: *this exact file was sealed by this party at this time, and the registry cannot quietly say otherwise.*

Seal is a registry of such statements. Anyone with an email account can seal a file. The file's SHA 256 fingerprint is made in the browser and only the fingerprint is sent, so the file never arrives. Extrafemi's own products (Fieldstone, Whetstone, Inkstone, SignSecure and TouchStone) seal the documents they produce, so that a record of how a position was reached can later be checked against what was exported. Anyone can check a seal, with the registry's help or without it.

The problem sounds small and is not. A signature on a hash is easy. The difficulty is everything around it: how the signer is identified, what the signature covers when the file is a PDF that other programs may rewrite, how a verifier knows the registry has not altered its past or issued a seal with a backdated time, what happens to every seal ever issued if the signature algorithm fails, and how an open service avoids lending its name to a file that does not deserve it.

### 1.1 Contributions

1. A seal format built from existing standards (JWS, JCS, JWKS, DID, Verifiable Credentials, Certificate Transparency, signed notes and RFC 3161), simple enough that a seal can be checked without our software (Section 4).
2. A file seal for PDF that is an incremental update after the original bytes, so that the original is untouched, later signatures do not break it and any change to the original does (Section 4.2).
3. An append only log with daily checkpoints that are time stamped by three authorities, committed to Bitcoin and offered to witnesses, so that history cannot be rewritten without being seen (Section 5).
4. A post quantum plan with three parts: a second signature on each seal, a hash based signature on each checkpoint, and a break date rule under which a seal's place in time is carried by the log's Bitcoin anchor when its signature no longer can be (Section 6).
5. A threat model for an open signing service, and the controls chosen against it, including controls aimed at the registry becoming a way to launder trust (Section 7).
6. A verification approach and an honest account of its limits (Sections 8 and 9), including which parts are tested against independent implementations and which only against themselves.

### 1.2 Scope and structure

Seal proves integrity, time and the identity of a sealer. It does not prove authorship or truth, and Section 9 is explicit about this. Section 2 reviews related work. Section 3 states the design principles. Section 4 describes the seal. Section 5 describes the log and its anchors. Section 6 describes the post quantum plan. Section 7 is the security analysis. Section 8 describes verification and measurement. Section 9 lists limitations, and Section 10 covers responsible use.

## 2 Background and related work

**Time stamping.** Haber and Stornetta (1991) posed the problem of proving that a digital document existed at a time without trusting a single party, and proposed linking and publishing hashes so that no one, the time stamping service included, could later backdate or forge a record. RFC 3161 (Adams et al., 2001) standardised the request and response for a trusted time stamping authority, and is the basis of the document time stamps in PDF. OpenTimestamps (Todd, 2016) aggregates digests into a Merkle tree and commits the root to the Bitcoin blockchain, so that the evidence rests on proof of work and not on the honesty of an authority.

**Transparency logs.** Crosby and Wallach (2009) showed how to build a tamper evident log with efficient proofs that an entry is in the log and that a later version of the log extends an earlier one. Certificate Transparency (Laurie et al., 2013; Laurie et al., 2021) put that design into practice for web certificates: a Merkle tree over the entries, signed tree heads, inclusion proofs and consistency proofs. The C2SP project specifies a signed note format, a checkpoint format and a witness protocol that Seal uses. A log by itself shows that the operator is consistent with themselves. A witness, an independent party that checks the log only grows and cosigns what it has checked, is what turns that into a statement about a split view.

**Signing.** A seal is a JSON Web Signature (Jones et al., 2015a), signed with the Edwards curve signature scheme Ed25519 (Bernstein et al., 2012; Josefsson & Liusvaara, 2017), with its use in JOSE specified in RFC 8037 (Liusvaara, 2017). Payloads are canonicalised with the JSON Canonicalization Scheme (Rundgren et al., 2020) so that the signed bytes do not depend on key order or spacing. Keys are published as a JSON Web Key Set (Jones, 2015b). Sigstore (Newman et al., 2022) applies related ideas, certificates tied to identity and a public log, to the signing of software.

**PDF signatures.** A PDF can be extended by an incremental update that appends new objects after the original bytes, and a cross reference section that points to them. This is how most PDF signatures are added without changing what they signed. The PAdES profile (ETSI, 2016) specifies a document time stamp: a signature of type document time stamp whose value is an RFC 3161 token over the bytes of the file.

**Post quantum signatures.** Shor (1999) showed that a quantum computer could factor integers and compute discrete logarithms in polynomial time, and Proos and Zalka (2003) adapted the discrete logarithm algorithm to elliptic curves, which are the basis of Ed25519. Whether and when such a computer will be built is an open question, and resource estimates are estimates. NIST has standardised a lattice based signature, ML-DSA (NIST, 2024a), and a stateless hash based signature, SLH-DSA (NIST, 2024b), the first because it is compact and fast and the second because its security rests only on the hash function. Signatures made today and relied on for years are exactly the ones such a break would affect.

**The gap.** None of these gives an ordinary person a way to seal a file in a minute, without a certificate and without uploading it, in a form that a stranger can check without trusting the registry, and that stays meaningful if the signature algorithm fails. Seal assembles the existing pieces into that service, and most of the work is in the joins.

## 3 Design principles

**P1. The file never arrives.** The registry needs the fingerprint, not the file. The fingerprint is made in the browser, and the library for products takes a hash computed by the product's own server. Data the registry does not hold cannot be stolen from it.

**P2. A seal must be checkable without us.** Every field a verifier needs is in the signed payload, the keys are published in standard forms, and the libraries ship with the keys of their release. If the registry disappeared, every file seal would still verify.

**P3. History must not be quietly rewritable.** Every seal is logged. The log's signed checkpoints are time stamped and anchored outside Extrafemi, and are cosigned by witnesses where witnesses exist. A seal with a backdated time, or a deleted seal, should be detectable by someone other than us.

**P4. Say what a seal proves, and nothing more.** The result of checking a seal leads with who sealed it, whether their domain is proved, and how new the account is, and says plainly that a seal is not a safety claim. A seal says that this file was sealed by this party at this time.

**P5. Do not become a way to lend false legitimacy.** An open signer can be used by someone who wants a bad file to look vouched for. Controls on new accounts, a way to report a seal, and a way to withdraw one are part of the design and not extras.

**P6. Evidence should outlast the algorithm.** A signature algorithm may fail. The design should make the time a seal existed provable by something that does not depend on that algorithm, and should offer a second signature from a different family.

**P7. Use standards, and say where they are drafts.** Where a standard exists, use it and test against an independent implementation. Where an identifier is provisional, such as the names for post quantum algorithms in JOSE and C2SP, say so in the specification.

**P8. Fail safe and say what is not done.** A check that cannot complete is not a pass. Every document states what is not built, including the parts of this report's own subject.

## 4 The seal

### 4.1 Format

A seal is a JWS in compact form with the protected header `{"alg":"EdDSA","kid":"k1","typ":"application/seal+jws"}`. The payload is JSON in the canonical form of RFC 8785, with these fields: a version (`v`, currently 3), the issuer (`iss`, the DID `did:web:seal.extrafemi.com`), the party (`p`, either `user` or a product name), an id unique within the party, the SHA 256 fingerprint of the sealed content as lowercase hex (`h`) with its algorithm (`alg`, `sha-256`), the time as an ISO 8601 string and as Unix seconds (`t`, `iat`), the sealer as shown to readers (`by`, a partly hidden email address, or empty for a product), and a kind (`k`) that is either `file` or `payload`.

Verifiers must refuse any `alg` other than `EdDSA` and must take every field from the signed payload and never from anywhere else. These two rules close the usual JWS pitfalls of accepting a signature with an algorithm of the attacker's choice and of trusting a field outside the signature.

Keys are published as a JWKS and in a DID document, and a seal can also be retrieved as a W3C Verifiable Credential (a `vc+jwt`). The registry keeps separate keys for seals and for the log, so a problem with one does not touch the other.

### 4.2 File seals in a PDF

A file seal covers the file's own bytes. For a PDF, the seal is added as an incremental update after the last byte of the original, which is left untouched. The update adds a stream holding a marker and the base64url of a small JSON object with the seal and the length of the original, and a new copy of the document catalog that points to it. The fingerprint is the SHA 256 of the first `len` bytes, which are exactly the original file. To check, a verifier finds the last marker, decodes it, verifies the JWS, hashes the first `len` bytes and compares.

The consequences are the ones we want. Anything added after the seal lies outside the first `len` bytes, so it does not break the signature. An earlier version of the checker therefore reported such a file as genuine; that was wrong, because a PDF incremental update appended after the seal can replace a page's content, and we found it by appending one to a sealed file and reading the result in a PDF viewer. The checker now rebuilds what a genuine seal and its document time stamp add after the sealed bytes and passes a file as genuine only if it ends exactly so. Anything else (a signature, a form field, a note, a changed page) gives the verdict `added`: the sealed original is intact, but the file is not the issued copy. Any change to the original does break it, and so does a full re save by another program that rewrites the file, which is the behaviour of any signature that covers the bytes. A file seal for other kinds of file is a fingerprint in the registry, found by hash.

A document time stamp, in the PAdES form, can be added as well. It is an RFC 3161 token over every byte of the file except its own slot, and it proves that the whole file, seal included, existed at the time. It needs no certificate of ours, because the authority's signature is what a reader checks.

### 4.3 Payload seals

A product that draws its PDF from known data seals a canonical text of that data and hides the text in the PDF, in the document information, in the XMP metadata and in a hidden stream. The fingerprint is the hash of that text. Nothing is drawn on a page. A product's server computes the hash itself and never trusts one from a browser; asking again with the same id and content returns the same seal, and the same id with other content is refused.

The limit is stated in the specification and repeated here: a payload seal does not prove that the words drawn on the pages match the hidden text. It proves that the hidden text is what was issued. A product therefore draws its pages from the same data that it seals.

### 4.4 Identity

A person who seals is identified by an email address that they proved by an emailed code, shown to readers in a partly hidden form, and by any domain they proved by a DNS TXT record at a name under `_extrafemi-seal`. A product is identified by a key that only authorises it to ask for seals under its own name; one product cannot seal as another. Passkeys (WebAuthn) are offered, and once an account has one, the actions that could do lasting harm, such as creating API keys or webhooks, closing the account and changing passkeys, require a passkey session.

Email is a weak identity. It is the default because it needs nothing from the person. The design response is to lead the verification result with who sealed and how new the account is, to prove domains for those who need a stronger statement, and to say what the seal does not prove (Section 7).

### 4.5 Batches, sidecars and credentials

A batch seal covers many items with one signature through a Merkle tree, and each item gets a proof. A batch writes about the same number of database rows whatever it holds, so batches are how volume is sealed. A sidecar is a small file holding the seal for a file that cannot carry it. The libraries check seals, sidecars, batch receipts, Merkle proofs and log notes.

## 5 The transparency log and its anchors

### 5.1 The log

Every seal is a leaf in a Merkle tree built as in Certificate Transparency. A leaf is the SHA 256 of a zero byte followed by the seal, and an inner node is the SHA 256 of a one byte followed by its two children. The tree root is signed as a checkpoint in the C2SP signed note format, with the origin, the size and the root. The registry returns an inclusion proof for a seal and a consistency proof between two sizes, both as in RFC 9162, so that anyone can check that a seal is in the log and that a later tree contains an earlier one and nothing was changed.

### 5.2 Daily anchors

On the first activity of each UTC day, the registry fixes that day's checkpoint and anchors it. The checkpoint is time stamped by three independent authorities under RFC 3161: FreeTSA and DigiCert, which sign with RSA, and Sigstore, which signs with ECDSA only. It is also committed to Bitcoin through OpenTimestamps, whose proof is pending until the calendar's transaction is confirmed, a matter of hours. The proofs are published and can be checked with OpenSSL and the OpenTimestamps client. A time stamp from a free authority is good evidence of when the checkpoint existed. It is not a qualified time stamp with legal status, and the specification says so.

The reason for several anchors is that no one of them should be the only witness to time. A single authority can be breached, can fail, or can use an algorithm that fails. Bitcoin rests on hashes and proof of work and not on a signature algorithm, and that property carries the break date rule in Section 6.

### 5.3 Witnesses

A witness checks that the log only grows and cosigns each daily checkpoint it has checked, following the C2SP witness protocol. The registry asks the witnesses it knows to cosign, and a witness is a small separate Worker that anyone can run. The code is written and tested, but only against itself and not against third party software. We state the consequence plainly: a witness run by Extrafemi adds little, since the registry's operator would then be vouching for its own consistency. The value is in witnesses run by other organisations, and none yet exist.

### 5.4 Mirror

A daily audited copy of the log is committed to a branch of the repository. The `audit` command of the command line tool downloads every record and checks every signature and the Merkle root against the signed checkpoints. A person who holds a copy of the log does not need the registry to show that a seal was there.

## 6 A plan for signatures that may not last

### 6.1 The problem

Every seal is signed with Ed25519, whose security rests on the difficulty of the discrete logarithm on an elliptic curve, the problem that Shor's algorithm, adapted by Proos and Zalka, solves on a large enough quantum computer. No such break has been shown publicly, and estimates of the resources needed are estimates. Seal prepares anyway, for a reason particular to its job. A seal is relied on years after it is made. If a forger could later produce a classical signature, the signature alone would no longer distinguish a genuine old seal from a forged one with an old date.

### 6.2 What is built

- **A second signature on each seal.** A seal can carry a `pq` field, a compact JWS over the same payload, with the algorithm `ML-DSA-65` and its key id in the protected header. Embedded seals and credentials carry it beside the classical signature.
- **A signature on each daily checkpoint from `ML-DSA-65`, and another from `SLH-DSA-SHA2-128f`.** The second is a hash based signature that rests only on SHA 256, kept as a backup that does not depend on lattice mathematics. They are extra lines on the signed note, which other tools ignore.
- **A time stamp authority that does not use RSA.** One of the three authorities, Sigstore's, signs with ECDSA only. ECDSA is not post quantum either, so the point is diversity and not safety.
- **No RSA in passkeys.** The RS256 algorithm was removed from the passkey code.
- **The break date rule**, below.

### 6.3 The break date rule

The published keys document may carry a policy field `classicalTrustedUntil`, a date. Once it is set, a seal with no valid post quantum signature is trusted only if the registry shows that it was in a daily checkpoint confirmed by Bitcoin before that date. Otherwise it is reported as classical only, and not trusted. A seal made after the break with a valid post quantum signature stays trusted.

The argument is this. A daily checkpoint contains the Merkle root of everything logged so far, and that root is committed to Bitcoin. A forger who can break the signature algorithm can make a new seal, but cannot put an entry into a checkpoint that was anchored earlier, because that would require a collision in the hash or a rewrite of the blockchain. The seal's place in time therefore cannot be backdated. The registry reports the first checkpoint that covers each entry and whether Bitcoin confirmed it, and the bound it gives is the end of the day after the checkpoint. Declaring a break changes the keys document, which is itself sealed in the log, so the declaration is a dated public event.

This does not make an old seal as good as a new one. It gives a seal that was anchored before the break a claim that does not rest on the classical signature, and it gives a seal made after the break a claim that rests on a different mathematical problem. A seal made before the log existed, or one that never reached a Bitcoin confirmed checkpoint, has neither.

### 6.4 Cost

Measured on a laptop in Node, an `ML-DSA-65` signature takes 4.5 ms and verifies in 1.5 ms. An `SLH-DSA-SHA2-128f` signature takes 40 ms and verifies in 3 ms. A seal's second signature adds about 3.3 KB, and the public key is 1.9 KB. The free plan of the platform that hosts the registry allows about 10 ms of CPU per request, which sealing already approaches, so an `ML-DSA-65` signature on every seal may exceed the free plan, and a hash based signature once a day almost certainly does. For this reason both are switches that are off until the operator sets them, and the operator is advised to measure on the real platform before enabling them. The private key for `ML-DSA-65` is held as its 32 byte seed, because the full key is larger than the platform's limit on the size of a secret, and the Worker rebuilds the key from the seed once per isolate, in about a millisecond.

### 6.5 What is not done

The Python and Go libraries ignore the `pq` field and do not apply the break date rule, since the vectors and tests would need `ML-DSA` there. No command line tool checks the post quantum signature on a checkpoint yet, though the library function does. The JOSE and C2SP identifiers for these algorithms are drafts, and the names may change. TLS, email authentication, passkeys and the Ed25519 signatures themselves are not post quantum, and the second signature and the anchored log are what carry trust if they fall. A seal with a valid second signature is accepted after a break even without a log anchor, which assumes `ML-DSA` holds.

## 7 Security analysis

### 7.1 Assets and trust boundaries

The registry runs as a Cloudflare Worker with a D1 database, and "the platform" in this report means Cloudflare. The assets are the signing keys, the integrity of the log, the privacy of sealers and the registry's availability. There are five boundaries. The browser to the registry is untrusted to trusted, over HTTPS only. Browser writes need a JSON body, a same site origin and a cookie; developer writes use a bearer key. The registry to its database uses parameterised statements only, and counters are single statement upserts. The registry to outside services sends only digests, a sign in code to the mail provider, and webhook bodies. Products to the registry use a bearer key, and the seal names the product the key belongs to. Anyone to the public log and registry is read only and public by design: ids, fingerprints, times, partly hidden addresses and titles. Files never cross the first boundary. Only fingerprints do.

### 7.2 Threats and controls

A STRIDE review in the repository lists the threats and the control for each. The main ones follow.

*Spoofing a sealer.* Seals name a partly hidden email proved by a code, domains proved by DNS, and products proved by keys. Withdrawal and the log make misuse visible. *Spoofing the service.* A fake seal site cannot issue a seal that verifies against the published keys, and clients can pin the keys; each library ships the keys of its release and the hash of the keys document, and the registry seals that document in the log, so every change to the published keys is a dated public event. *Tampering with a document.* The seal covers the bytes, or a tree of items, and verification recomputes. *Tampering with history.* The log is append only with signed checkpoints, anchored daily at three time stamp authorities and at Bitcoin, and cosigned by witnesses where there are any. *Repudiation.* A seal is signed and logged, and account events are logged with hashed account ids.

*Information disclosure.* Every query filters by the account id taken from the signed cookie or key, and the tests check it. API answers are not cacheable. Only a partly hidden email is stored or shown; the full address is in the cookie only. Each day, old codes, counters, delivery records and alerts are deleted, and production data is never copied into tests. *Denial of service.* Limits apply per account and per address, bodies and batches are capped, and the platform sits in front. *Elevation of privilege.* API keys can only seal, and cannot reach routes for accounts, keys, webhooks or domains; this is tested. *Server side request forgery.* Webhooks must be public https hosts on port 443, with no IP addresses and no local names. *Session theft.* The cookie is host prefixed, HttpOnly, Secure and SameSite, signing out invalidates every session, and sensitive actions need a step up.

*Key compromise.* Seal and log keys are separate. A key can be withdrawn by setting a `notAfter` time in the keys document; verifiers ignore anything the key signed after it, and seals made before it still verify. Each seal's time is inside its signature, so a late seal cannot be dated earlier, and the log lets the moment a key stopped being trustworthy be argued from public evidence. A rotation procedure and a drill are documented. The private keys are platform secrets, imported as non extractable keys, and not in a hardware module. That is a stated weakness (Section 9).

*Supply chain.* The Worker has no runtime dependencies; the PDF library and the QR library are vendored and listed in a software bill of materials. Releases are built in a workflow with every action pinned to a commit, read only permissions and no `pull_request_target`; dependencies are installed without running scripts, and Dependabot has a cooldown of a week so that a brand new release is not picked up at once. Publication to the package registries is through short lived trusted publishing credentials, with no token stored, and waits for approval in a protected environment. Each release file carries a checksum and, where configured, a seal of its own, logged publicly.

### 7.3 Laundering trust

An open signer has a risk that a closed one does not. A person can seal a bad file and show the seal as if it were an endorsement. Seal cannot prevent sealing. It controls the presentation and the abuse. The result of checking a seal leads with who sealed it, whether their domain is proved, and how new the account is, and says that a seal is not a safety claim. New accounts are limited to 5 seals a day for their first 3 days, against 20 a day afterwards. Reserved seal ids expire in an hour and bind to one account. Anyone can report a seal, and the operator can withdraw one, which is listed in a signed revocation list that can be downloaded and checked offline. We do not claim that this is enough, and Section 10 returns to it.

### 7.4 Not covered

A sealer's email account being compromised is not covered: anyone who controls it can seal as that address, and domain proof and withdrawal limit the damage. The truth or lawfulness of what is sealed is not covered. The default sign in is an emailed code, which a live phisher can relay, so passkeys are offered and required for the actions with lasting effect once an account has one.

## 8 Verifying and measuring the system

### 8.1 Tests

The offline JavaScript suite runs 236 checks across the library, file seals on four PDF makers, formats, standards conformance, keys, the command line, time stamps, PAdES, OpenTimestamps, the post quantum signatures, the witness and the interface description, and none fails.  Further tests run against a locally running Worker: product sealing, accounts, seals and domains, passkeys with a software authenticator, abuse handling including reports and takedown, and the log's proofs, checkpoints, keys and credentials. We did not rerun those for this report, so the counts given here are for the offline suite, the Python tests and the Go tests, which we ran on 6 December 2026. The Python library passes its 7 tests and the Go library its tests; both read the vectors that the JavaScript library produces, so a seal made by one implementation is checked by the other two. The Python library depends on the `cryptography` package, whereas the JavaScript and Go libraries use only their standard facilities.

### 8.2 Independent implementations

Where an independent implementation exists, we tested against it. The Ed25519 and JWS signatures are checked against `jose`. The canonical JSON follows RFC 8785, with the ordering example of its appendix tested. The Merkle proofs are tested against a reference tree, in the test file that needs a running Worker. The RFC 3161 request is byte identical to the one OpenSSL makes, and the time stamp token and the DigiCert chain are verified by OpenSSL. The PAdES document time stamp is verified by OpenSSL on four PDF makers. The OpenAPI description is validated and a test checks that every route in the Worker is documented.

### 8.3 What the tests do not establish

The witness code is tested against itself and not against third party software. The PAdES time stamp has not been opened in Acrobat. The passkey code has been tested with a software authenticator and not with real devices. The post quantum signatures are checked by the JavaScript library alone. The W3C status list is a signed list and not yet the Bitstring Status List format. C2PA Content Credentials are not implemented, and we have not yet checked whether they support PDF. We did not run a mutation campaign that breaks each safeguard on purpose to see whether a test fails.

### 8.4 Self assessment against ASVS

We assessed Seal against every requirement of OWASP ASVS 4.0.3 (286 listed, 8 deleted or merged by OWASP, so 278 assessed), from the code, the tests and the live configuration. At Level 1 there are 128 requirements, of which 80 are met, 10 are partly met, none is not met and 38 do not apply. At Level 2 there are 259, with 135 met, 39 partly met, none not met and 85 not applicable. Across all three levels there are 278, with 138 met, 51 partly met, none not met and 89 not applicable. Counting only the requirements that apply, Level 1 is 89% met and Level 2 is 78% met. The assessment was made by the people who wrote the code. It has not been independently verified and no penetration test has been done, and "met" means "we believe so, and here is the evidence". The partly met items are listed with reasons; the most important is that emailed codes remain the default way in.

### 8.5 Capacity and speed

On the free plan, the platform counts every index entry as a row written, and a seal writes 10 to 14 rows. With a limit of 100,000 rows a day, this allows 7,000 to 10,000 seals a day, measured with the repository's capacity script. A batch writes about 12 rows whatever it holds, and checking a seal writes nothing, so the request limit, about 100,000 a day, comes first for checking. Locally, a seal takes about 6 ms and a 200 item batch about 10 ms of wall time including the database. Batches are capped at 256 items because the free plan allows about 10 ms of CPU per request. The cost of the post quantum measures is in Section 6.4.

## 9 Limitations and threats to validity

**What a seal does not prove.** It does not prove that a file is true, that it is lawful, that the sealer wrote it, or that a person and not a model wrote it. A seal on a file produced with a model records that the file is as sealed. It is useful as evidence of a process, in the way that a dated, sealed record of how an argument was built shows what the author did, and it is not a defence against a determined accuser who refuses to look.

**Identity rests on email.** Anyone who controls an email account can seal as that address. Domain proof and passkeys help those who use them, and the verification result leads with the weakness.

**The operator holds the keys.** The signing keys are platform secrets and not in hardware, and the person who sets a secret handles the key once. A hardware backed or threshold arrangement is worth evaluating before large scale use. The registry is also a single operator, and a witness run by the operator adds little.

**Witnesses do not yet exist.** The log's strongest property, that a split view is detectable, depends on independent witnesses. Until some operate, the log's consistency is evidenced by the daily time stamps and the Bitcoin anchor, which show that a checkpoint existed by a time, and not by independent cosignatures.

**Free time stamp authorities.** The authorities used are free, and their time stamps are evidence of existence at a time and not qualified time stamps with legal status.

**A payload seal does not bind the visible page.** A product that draws a page from different data than the data it sealed would still produce a genuine seal.

**Seals made before the log existed** are not in it, and have only their signature.

**The post quantum measures are switches.** They are off by default because of their cost on the free plan, so seals made without them depend on Ed25519 and, after a break, on the Bitcoin anchored log alone. The Python and Go libraries do not yet apply the break date rule.

**Self assessment and self testing.** The ASVS assessment and the tests were written by the authors. The system has not been penetration tested and has had no independent security review.

**Provisional identifiers.** The names and algorithm identifiers for post quantum signatures in JOSE and C2SP are drafts and may change, which would require a version of the format.

**Self interest.** The software is built by the first author and used in the first author's products.

## 10 Responsible use

A sealing service can lend credibility to what it seals. The design tries to ensure that it lends only what it has, which is integrity and time. The result of a check leads with the sealer and says that a seal is not a safety claim, and the terms say that the sealer and not Extrafemi is responsible for what is sealed. New accounts are limited, reports are accepted and the operator can withdraw a seal. These are controls on presentation and on abuse, and none of them stops a person from sealing a bad file.

Sealing text made with a model has a particular risk. A sealed record of a process can be offered as proof that a person did the work, and the seal says nothing of the kind. We recommend that anyone who relies on a seal reads what it says, treats it as evidence of integrity and time and of the sealer's identity, and asks for the process behind the work when authorship matters. We also recommend that people who are asked for a seal are told what it does and does not show.

Privacy is part of the responsible use. Seal stores a partly hidden email address, the log holds no personal data, and the file never arrives. Sealed records are public by design, so a person who seals something should know that the fingerprint, the time and the partly hidden address are visible to anyone.

## 11 Conclusion

We have described Seal, a registry in which a person or a product can seal a file without uploading it, and anyone can check the seal without trusting the registry. A seal is a compact signature over a canonical payload, a PDF seal is an incremental update that leaves the original bytes untouched, and every seal is a leaf in a Merkle log whose daily checkpoints are time stamped by three authorities, committed to Bitcoin and offered to witnesses. A second signature from a post quantum algorithm and a break date rule give the evidence a path past a failure of the classical algorithm. The verification is a mixture of tests across three implementations, checks against independent software where it exists, and a self assessment against OWASP ASVS, and we have been explicit about where it falls short: the witnesses are not yet independent, the keys are not in hardware, identity rests on email, the assessment has not been checked by anyone else, and the post quantum measures are switches. What a seal can honestly say is narrow, that this file was sealed by this party at this time and the registry cannot quietly say otherwise, and the narrowness is deliberate.

## Declarations

**Competing interests.** The software described is developed and maintained by the first author, and is released under the MIT licence.

**Funding.** The project is funded by Extrafemi via Extrafemi Labs and Extrafemi Research.

**Data and code availability.** The source code, the tests, the test vectors, the specification, the threat model and the ASVS assessment are in the project repository at https://github.com/obasaolorunfemi-ai/seal. The registry's published keys are at https://seal.extrafemi.com/.well-known/seal-keys.json and its log checkpoint at https://seal.extrafemi.com/log/checkpoint.

**Use of AI tools.** Parts of the software and of this report were produced with the assistance of an AI model, and every reference was checked against Crossref, arXiv, the RFC Editor or the publisher by the process described below.

**Affiliation.** Both authors: Extrafemi Research.

## References

**Note on the references.** Each reference with a DOI was retrieved from Crossref and checked against the cited title, authors, year and venue. Each arXiv preprint was checked against arXiv, each RFC against the RFC Editor, and each web page was checked to resolve at the time of writing. The paper by Crosby and Wallach was checked against the PDF served by USENIX.

- Adams, C., Cain, P., Pinkas, D., & Zuccherato, R. (2001). *Internet X.509 public key infrastructure time-stamp protocol (TSP)* (RFC 3161). RFC Editor. https://www.rfc-editor.org/rfc/rfc3161
- Bernstein, D. J., Duif, N., Lange, T., Schwabe, P., & Yang, B.-Y. (2012). High-speed high-security signatures. *Journal of Cryptographic Engineering*, *2*(2), 77–89. https://doi.org/10.1007/s13389-012-0027-1
- Crosby, S. A., & Wallach, D. S. (2009). Efficient data structures for tamper-evident logging. In *Proceedings of the 18th USENIX Security Symposium*. USENIX Association. https://www.usenix.org/legacy/event/sec09/tech/full_papers/crosby.pdf
- ETSI. (2016). *Electronic signatures and infrastructures (ESI); PAdES digital signatures; Part 1: Building blocks and PAdES baseline signatures* (ETSI EN 319 142-1 V1.1.1). https://www.etsi.org/deliver/etsi_en/319100_319199/31914201/01.01.01_60/en_31914201v010101p.pdf
- Haber, S., & Stornetta, W. S. (1991). How to time-stamp a digital document. *Journal of Cryptology*, *3*(2), 99–111. https://doi.org/10.1007/BF00196791
- Jones, M. (2015b). *JSON Web Key (JWK)* (RFC 7517). RFC Editor. https://www.rfc-editor.org/rfc/rfc7517
- Jones, M., Bradley, J., & Sakimura, N. (2015a). *JSON Web Signature (JWS)* (RFC 7515). RFC Editor. https://www.rfc-editor.org/rfc/rfc7515
- Josefsson, S., & Liusvaara, I. (2017). *Edwards-curve digital signature algorithm (EdDSA)* (RFC 8032). RFC Editor. https://www.rfc-editor.org/rfc/rfc8032
- Laurie, B., Langley, A., & Kasper, E. (2013). *Certificate transparency* (RFC 6962). RFC Editor. https://www.rfc-editor.org/rfc/rfc6962
- Laurie, B., Messeri, E., & Stradling, R. (2021). *Certificate transparency version 2.0* (RFC 9162). RFC Editor. https://www.rfc-editor.org/rfc/rfc9162
- Liusvaara, I. (2017). *CFRG elliptic curve Diffie-Hellman (ECDH) and signatures in JSON object signing and encryption (JOSE)* (RFC 8037). RFC Editor. https://www.rfc-editor.org/rfc/rfc8037
- National Institute of Standards and Technology. (2015). *Secure hash standard (SHS)* (FIPS PUB 180-4). https://doi.org/10.6028/NIST.FIPS.180-4
- National Institute of Standards and Technology. (2024a). *Module-lattice-based digital signature standard* (FIPS 204). https://doi.org/10.6028/NIST.FIPS.204
- National Institute of Standards and Technology. (2024b). *Stateless hash-based digital signature standard* (FIPS 205). https://doi.org/10.6028/NIST.FIPS.205
- Newman, Z., Meyers, J. S., & Torres-Arias, S. (2022). Sigstore: Software signing for everybody. In *Proceedings of the 2022 ACM SIGSAC Conference on Computer and Communications Security* (pp. 2353–2367). ACM. https://doi.org/10.1145/3548606.3560596
- Olorunfemi, O., & Olusegun, P. (2026a). *Assay: Checking AI-written text against evidence, one question at a time* (Extrafemi Research Paper No. 26-010). Extrafemi Research. https://research.extrafemi.com/read/assay
- Olorunfemi, O., & Olusegun, P. (2026b). *Chisel: Finding the signs of machine written prose in the open, without a score* (Extrafemi Research Paper No. 26-012). Extrafemi Research. https://research.extrafemi.com/read/chisel
- OWASP Foundation. (2021). *OWASP Application Security Verification Standard 4.0.3*. https://github.com/OWASP/ASVS/tree/v4.0.3
- Proos, J., & Zalka, C. (2003). Shor's discrete logarithm quantum algorithm for elliptic curves. arXiv. https://arxiv.org/abs/quant-ph/0301141
- Rundgren, A., Jordan, B., & Erdtman, S. (2020). *JSON canonicalization scheme (JCS)* (RFC 8785). RFC Editor. https://www.rfc-editor.org/rfc/rfc8785
- Shor, P. W. (1999). Polynomial-time algorithms for prime factorization and discrete logarithms on a quantum computer. *SIAM Review*, *41*(2), 303–332. https://doi.org/10.1137/S0036144598347011
- Todd, P. (2016). *OpenTimestamps: Scalable, trust-minimized, distributed timestamping with Bitcoin*. https://petertodd.org/2016/opentimestamps-announcement
- C2SP. (n.d.). *C2SP specifications: Signed note, tlog checkpoint, tlog witness and tlog cosignature*. https://c2sp.org/
