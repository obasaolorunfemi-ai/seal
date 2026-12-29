import re
head='''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>%(title)s | Seal</title>
<meta name="description" content="%(desc)s">
<meta name="color-scheme" content="light">
<meta name="theme-color" content="#fbfbf9">
<link rel="preload" href="/fonts/inter-latin-wght-normal.woff2" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="/site.css">
<script src="/js-flag.js"></script>
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<div class="pagehead alt">
<header class="top alt"><div class="wrap bar"><a class="brand" href="/" aria-label="Seal home"><b>Seal</b></a>
<button class="menu" id="menu" type="button" aria-expanded="false" aria-controls="nav"><svg class="bars" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 8h16M4 16h16"/></svg><svg class="x" viewBox="0 0 24 24" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18"/></svg><span class="sr">Menu</span></button>
<nav class="nav" id="nav" aria-label="Main"><a href="/verify">Check a file</a><a href="/developers">Developers</a><a href="/docs">Documentation</a><a href="/faq">FAQ</a><a href="/status">Status</a><span id="acct"></span><a class="btn" href="/app">Seal a file</a></nav></div></header>
<section class="wrap hero-in" aria-label="Page title"><p class="label">%(kicker)s</p><h1>%(h1)s</h1><p class="lede">%(lede)s</p></section>
</div>
<main class="%(mainclass)s" id="main">
%(body)s
</main>
%(footer)s
<script src="/menu.js"></script>
%(script)s</body>
</html>
'''
pages={}
pages['spec']=dict(title='Specification',desc='How a seal is made, stored, logged and checked. Open, built on IETF and W3C standards.',kicker='Specification · Version 1',h1='How a seal <em>works.</em>',
lede='This page describes the seal precisely enough for anyone to check one without our software. It is built on published standards, listed at the end.',
body='''
<h2>What a seal says</h2>
<p>A seal says: the file with this SHA 256 fingerprint was sealed by this issuer at this time. The issuer is either a person (shown as a partly hidden email address, plus any domain they have proved they control) or one of our products: Fieldstone, Whetstone, Inkstone or SignSecure. We sign it with an Ed25519 key.</p>

<h2>The seal itself</h2>
<p>A seal is a JSON Web Signature in compact form (RFC 7515), signed with EdDSA over Ed25519 (RFC 8037). The payload is JSON in the canonical form of RFC 8785, so the signed bytes never depend on key order or spacing.</p>
<h3>Protected header</h3>
<pre>{ "alg": "EdDSA", "kid": "k1", "typ": "application/seal+jws" }</pre>
<h3>Payload</h3>
<div class="scroll"><table><thead><tr><th>Field</th><th>Meaning</th></tr></thead><tbody>
<tr><td><code>v</code></td><td>Always 3.</td></tr>
<tr><td><code>iss</code></td><td>The issuer, <code>did:web:seal.extrafemi.com</code>.</td></tr>
<tr><td><code>p</code></td><td><code>user</code>, or the product name.</td></tr>
<tr><td><code>id</code></td><td>The seal id, unique within <code>p</code>.</td></tr>
<tr><td><code>h</code></td><td>Lowercase hex SHA 256 fingerprint of the sealed content.</td></tr>
<tr><td><code>alg</code></td><td><code>sha-256</code>.</td></tr>
<tr><td><code>t</code>, <code>iat</code></td><td>When it was sealed, as an ISO 8601 time and as Unix seconds.</td></tr>
<tr><td><code>by</code></td><td>The sealer as shown to readers: a partly hidden email address, or empty for a product.</td></tr>
<tr><td><code>k</code></td><td><code>file</code> (the fingerprint is of a file's own bytes) or <code>payload</code> (the fingerprint is of text a product hid in its document).</td></tr>
</tbody></table></div>
<p>Keys are published as a JWKS at <a href="/.well-known/jwks.json">/.well-known/jwks.json</a> (RFC 7517) and in the DID document at <a href="/.well-known/did.json">/.well-known/did.json</a>. Any JOSE library can verify a seal with them. Readers must refuse any <code>alg</code> other than <code>EdDSA</code> and must take every field from the signed payload, never from anywhere else.</p>

<h2>File seals in a PDF</h2>
<p>The seal is added as an incremental update, after the last byte of the original file, which is left untouched. The update adds a stream object holding the line <code>EXTRAFEMI-SEAL-V2 </code> followed by base64url of <code>{"seal": "&lt;jws&gt;", "len": N}</code>, and a new copy of the document catalog that points to it with the key <code>/ExtrafemiSeal</code>. It uses a classic cross reference table or a cross reference stream, to match the file it extends.</p>
<p><code>h</code> is the SHA 256 of the first <code>len</code> bytes, which are exactly the original file. To check: find the last <code>EXTRAFEMI-SEAL-V2 </code> marker, decode, verify the JWS, hash the first <code>len</code> bytes and compare with <code>h</code>. Anything added after the seal (a signature, a form field, a note) does not break it. Any change to the original does, as does a full re save by another program.</p>

<h3>Document time stamps</h3>
<p>A PDF can also carry a PAdES document time stamp (ETSI EN 319 142, ISO 32000 2): a signature of type <code>/DocTimeStamp</code> whose value is an RFC 3161 token over every byte of the file except the token's own slot. It proves the whole file, seal included, existed at that time, and readers such as Acrobat list it in their signature panel. It needs no certificate of ours. The authority's signature is what a reader checks.</p>
<h2>Payload seals (products)</h2>
<p>A product that draws its PDF from known data seals a canonical text of that data and hides the text in the PDF (Info key <code>/ExtrafemiPayload</code>, with the seal in <code>/ExtrafemiSeal</code> and in XMP under <code>https://seal.extrafemi.com/ns/1.0/</code>). <code>h</code> is the SHA 256 of that text.</p>

<h2>The registry</h2>
<div class="scroll"><table><thead><tr><th>Call</th><th>What it does</th></tr></thead><tbody>
<tr><td><code>GET /v1/lookup?p=&amp;id=</code></td><td>What the registry holds for one seal.</td></tr>
<tr><td><code>GET /v1/by-hash?h=</code></td><td>Every seal over a file fingerprint, for any file type.</td></tr>
<tr><td><code>GET /v1/credential?id=</code></td><td>The seal as a W3C Verifiable Credential 2.0 (JWT, <code>typ: vc+jwt</code>), issued by <code>did:web:seal.extrafemi.com</code>.</td></tr>
<tr><td><code>GET /v1/revoked</code></td><td>A signed list of withdrawn seals (a JWS). Download and check it offline.</td></tr>
<tr><td><code>POST /v1/timestamp</code></td><td>Relays a SHA 256 digest to a public time stamping authority and returns the RFC 3161 response, for adding a document time stamp to a PDF. Signed in or product key only.</td></tr>
<tr><td><code>POST /v1/seal</code></td><td>People seal a fingerprint (signed in). <code>POST /v1/sign</code> is for products, with a product key.</td></tr>
</tbody></table></div>

<h2>The transparency log</h2>
<p>Every seal is a leaf in a Merkle tree built as in Certificate Transparency (RFC 6962, restated in RFC 9162). The leaf is <code>SHA 256(0x00 || jws)</code>, and an inner node is <code>SHA 256(0x01 || left || right)</code>.</p>
<p>The tree root is signed as a checkpoint in the C2SP signed note format, at <a href="/log/checkpoint">/log/checkpoint</a>. It is three lines (origin <code>seal.extrafemi.com/log</code>, size, base64 root), a blank line, and a signature line starting with an em dash and the key name <code>seal.extrafemi.com</code>. The signature is Ed25519 over the three lines.</p>
<p><code>GET /v1/log/proof?p=&amp;id=</code> returns an inclusion proof for a seal. <code>GET /v1/log/consistency?from=&amp;to=</code> returns a proof that a later tree contains an earlier one and nothing was changed. Both follow RFC 9162. With them, anyone can check that a seal is in the log and that we have not rewritten history.</p>
<h3>Witnesses</h3>
<p>A witness is an independent party that checks the log only grows and cosigns each daily checkpoint it has checked (C2SP tlog-witness, with the <code>cosignature/v1</code> signature). Cosignature lines are added under our signature line. The witnesses we ask, with their keys, are listed at <a href="/log/witnesses">/log/witnesses</a>, and anyone can run one: see <code>witness/</code> in the repository. A witness we run ourselves adds little. The value is in witnesses run by other organisations.</p>
<h3>Daily anchors outside Extrafemi</h3>
<p>On the first activity of each UTC day we fix that day's checkpoint and anchor it. It is time stamped by three independent authorities under RFC 3161 (FreeTSA and DigiCert, which sign with RSA, and Sigstore, which signs with ECDSA only), and committed to Bitcoin through OpenTimestamps. The digest in both is the SHA 256 of the checkpoint's three line body. Get them at <a href="/log/daily">/log/daily</a>, <code>/log/daily/&lt;day&gt;.tsr</code> and <code>/log/daily/&lt;day&gt;.ots</code>.</p>
<pre>openssl ts -verify -in seal-log-DAY-freetsa.org.tsr -digest DIGEST -sha256 -CAfile tsa-ca.pem
ots upgrade seal-log-DAY.ots   # after a few hours, then
ots verify seal-log-DAY.ots</pre>
<p>A time stamp from a free authority is good evidence of when the checkpoint existed. It is not a qualified time stamp with legal status. The Bitcoin anchor is pending until the calendar's transaction is confirmed, which takes a few hours.</p>

<h2>Post quantum signatures</h2>
<p>If the algorithms behind today's signatures were ever broken, by a quantum computer or by mathematics, a forger could sign seals in our name. Two measures answer that. First, every seal and every daily checkpoint can carry a second signature from a post quantum algorithm. A seal's <code>pq</code> field is a compact JWS over the same payload, with <code>alg</code> <code>ML-DSA-65</code> (FIPS 204) and its key id in the protected header; embedded seals and certificates carry it beside the classical one. The daily checkpoint also gets an <code>SLH-DSA-SHA2-128f</code> (FIPS 205) signature, which rests only on SHA 256, as a backup that does not depend on lattice mathematics. They are extra lines on the signed note, named <code>seal.extrafemi.com+mldsa65</code> and <code>seal.extrafemi.com+slhdsa128f</code>, and other tools ignore them. The names and algorithm bytes are provisional until the JOSE and C2SP registrations settle.</p>
<p>Second, a break date rule. The published keys document may carry <code>policy.classicalTrustedUntil</code>, a date. Once it is set, a seal with no valid post quantum signature is trusted only if the registry shows it was in a daily checkpoint confirmed by Bitcoin before that date. That evidence rests on hashes and proof of work, not on any signature algorithm, and a forger cannot go back and place an entry in a log that was anchored before the break. A seal that fails both tests is reported as <code>classical-only</code>, not trusted. The check is in the JavaScript library today; the Python and Go libraries do not apply the rule yet.</p>

<h2>Limits</h2>
<ul>
<li>A genuine file seal proves the file is byte for byte what was sealed, and that the sealer (identified as above) sealed it then. It does not prove the contents are true or who the person is.</li>
<li>A payload seal does not prove that what is drawn on a page matches the hidden text.</li>
<li>Seals made before the transparency log existed are not in it.</li>
<li>The log signing key also signs seals. A separate log key is planned.</li>
</ul>

<h2>Standards used</h2>
<div class="scroll"><table><thead><tr><th>Standard</th><th>Used for</th></tr></thead><tbody>
<tr><td>FIPS 180 4</td><td>SHA 256 fingerprints and tree hashes.</td></tr>
<tr><td>RFC 8032, RFC 8037</td><td>Ed25519 signatures, and their use in JOSE.</td></tr>
<tr><td>RFC 7515, RFC 7517</td><td>JWS seals and the JWKS.</td></tr>
<tr><td>RFC 8785</td><td>Canonical JSON for signed payloads.</td></tr>
<tr><td>RFC 6962, RFC 9162</td><td>The Merkle tree and its proofs.</td></tr>
<tr><td>C2SP signed note, tlog checkpoint</td><td>The checkpoint format, readable by existing log tools.</td></tr>
<tr><td>RFC 3161</td><td>Independent time stamps of each daily checkpoint, and document time stamps in PDFs.</td></tr>
<tr><td>ETSI EN 319 142 (PAdES)</td><td>The document time stamp structure inside a PDF.</td></tr>
<tr><td>C2SP tlog-witness, tlog-cosignature</td><td>Witnesses that cosign checkpoints.</td></tr>
<tr><td>OpenTimestamps</td><td>Bitcoin anchoring of each daily checkpoint.</td></tr>
<tr><td>W3C DID Core, did:web</td><td>The issuer identity.</td></tr>
<tr><td>W3C Verifiable Credentials 2.0, VC JOSE COSE</td><td>Seals exported as credentials.</td></tr>
<tr><td>ISO 32000 (PDF)</td><td>Incremental updates, the same mechanism PDF signatures use.</td></tr>
<tr><td>RFC 9116</td><td>security.txt.</td></tr>
</tbody></table></div>
''')
pages['terms']=dict(title='Terms',desc='The terms for using Seal.',kicker='Terms · Version 1',h1='Terms of <em>use.</em>',lede='Plain terms for a free service. Please read the section on what a seal does and does not prove.',
body='''
<h2>1. The service</h2>
<p>Seal, run by Extrafemi Labs, lets you record the fingerprint of a file with a signed time and your partly hidden email address, and lets anyone check a file against those records. It is free, with a limit of 20 seals a day per account, and it may change or stop.</p>
<h2>2. What a seal proves</h2>
<p>A seal shows that a file with a given fingerprint was recorded by the holder of an email address at a given time. It does not show that the contents are true, lawful or original, that the sealer wrote them, or who the sealer is beyond their email address and any domain they have proved. A seal is evidence, not a legal signature or a certificate. It is not a qualified electronic signature or time stamp. Ask a lawyer before relying on one in a legal matter.</p>
<h2>3. Your account</h2>
<p>You sign in with a code sent to your email address. You are responsible for what is sealed under it. You must have the right to seal what you seal, and you must not use the service to mislead people, to impersonate anyone, or to break the law. We may withdraw seals or close accounts that do.</p>
<h2>4. Your files</h2>
<p>Your files are read in your browser and are never uploaded. We receive and keep only the fingerprint, the time, your partly hidden email address, and the title you choose to add, which is public.</p>
<h2>5. Withdrawing and closing</h2>
<p>You can withdraw any of your seals. A withdrawn seal stays in the registry and the log, marked as withdrawn, so people who relied on it can see what happened. If you close your account, we delete your account record and domain records and remove your titles. Your seals remain in the registry and the log without them, because other people may rely on them.</p>
<h2>6. No warranty, limits of liability</h2>
<p>The service is provided as it is, without promises that it will be available or error free. To the extent the law allows, Extrafemi Labs is not liable for loss arising from your use of the service or from reliance on a seal.</p>
<h2>7. Changes</h2>
<p>We may update these terms and will date the change on this page. Using the service after a change means you accept it.</p>
<p class="cap">Version 1, December 2026.</p>
''')
pages['privacy']=dict(title='Privacy',desc='What Seal stores, and what it does not.',kicker='Privacy · Version 1',h1='What we <em>keep.</em>',lede='Short version: your files never reach us. We keep a fingerprint, a time, and a partly hidden email address.',
body='''
<h2>What we do not collect</h2>
<p>Your files. A file is read in your browser to work out its fingerprint, and only the fingerprint is sent. We do not run analytics on this site and we do not set advertising or tracking cookies.</p>
<h2>What we keep</h2>
<ul>
<li><strong>Seals:</strong> the fingerprint, the time, the seal id, a partly hidden version of your email address (for example <code>a***@example.com</code>), and an optional title you choose. These are public. Anyone can look up a fingerprint and see the seals over it.</li>
<li><strong>Your account:</strong> a partly hidden form of your email address (the full address is not stored on our side: it lives only in your signed in cookie and in the sign in email), when you first signed in, the domains you asked to verify, and a count of today's seals. These are private to us and you. You can download all of it from the page where you manage your seals.</li>
<li><strong>Sign in codes:</strong> stored only as a keyed hash, for 10 minutes, and deleted after use.</li>
<li><strong>The transparency log:</strong> a hash of each seal, kept forever by design, and published in daily checkpoints that are time stamped by outside authorities and Bitcoin. Once published, a checkpoint cannot be withdrawn.</li>
<li><strong>Rate limit counters:</strong> a keyed hash of your network address, for about two hours, to limit abuse.</li>
</ul>
<h2>Who else sees data</h2>
<p>If you add a passkey we keep only its public key, a name you give it and when it was last used. If you report a seal we keep what you wrote, and the email address if you gave one, for a year. We also delete, each day, old sign in codes, rate counters, usage counts, webhook delivery records and alerts. Resend sends the sign in email, so it sees your email address and the code. API keys are stored only as a keyed hash; webhook addresses you add are stored so we can call them. Cloudflare runs the service and sees ordinary connection data. FreeTSA, DigiCert, Sigstore and the OpenTimestamps calendars receive only the daily checkpoint digest, which reveals nothing about any seal.</p>
<h2>A cookie</h2>
<p>When you sign in we set one cookie that keeps you signed in for 30 days. It is not used for anything else.</p>
<h2>Your choices</h2>
<p>You can withdraw any seal, and you can delete your account from the page where you manage your seals. Deleting removes your account record, your domains and your titles. Your seals stay in the registry and the log, without them, because other people may rely on them, and the log cannot be rewritten.</p>
<p class="cap">Version 1, December 2026.</p>
''')
pages['security']=dict(title='Security',desc='How to report a security problem with Seal, and how we protect the signing key.',kicker='Security · Policy',h1='Report a <em>problem.</em>',lede='If you find a way to forge a seal, read data that is not yours or take the service down, please tell us. We will thank you.',
body='''
<h2>How to report</h2>
<p>Use the contact form at <a href="https://extrafemi.com/contact">extrafemi.com/contact</a> and put "Seal security" in the message. Give us the steps to reproduce it. Please do not publish the problem until we have had a reasonable time, which we ask to be 90 days, to fix it. Our machine readable contact is at <a href="/.well-known/security.txt">/.well-known/security.txt</a> (RFC 9116).</p>
<h2>What we ask of you</h2>
<ul><li>Test only with your own accounts and files.</li><li>Do not access or change other people's data, and do not degrade the service.</li><li>Do not use social engineering or physical attacks.</li></ul>
<p>If you follow these, we will not take legal action over good faith research.</p>
<h2>In scope</h2>
<p>This site and its API, the seal format, the library and command line tool, the transparency log and its checkpoints.</p>
<h2>How we protect the signing key</h2>
<ul>
<li>The signing key is a secret of the Worker and is never in the repository. The public key is published in several standard places.</li>
<li>The public keys document is itself sealed. Whenever it changes, the service seals its exact bytes (issuer <code>seal</code>, id <code>KEYS-</code> plus the first 16 characters of its SHA 256) and the seal goes into the log, so a change to the keys is a dated, public event. Each library carries the keys of its release and the hash of that document.</li>
<li>Keys have an id, so a new key can be added and the old one kept for checking older seals. The plan for rotation is to add a new key, sign with it from a set date, and keep both public keys listed.</li>
<li>Every seal is in a public log whose checkpoints are anchored outside Extrafemi, so a misused key cannot rewrite or backdate history.</li>
<li>Each product has its own key to ask for seals, and a seal always names the product the key belongs to.</li>
</ul>
<p>Known limits: the signing key is held as a Cloudflare secret, not in a hardware module, and one key signs both seals and checkpoints. Splitting these is on our list.</p>
<h2 id="thanks">Thanks</h2>
<p>Nobody yet. You could be first.</p>
''')

pages['api']=dict(title='API guide',desc='Seal files and batches from your own code, check seals, and get told by webhook. With examples.',kicker='API guide · Version 1',h1='Seal from <em>your code.</em>',lede='You send a fingerprint, never the file. The full description is in <a href="/openapi.json">OpenAPI 3.1</a>; this page is the short version.',
body='''
<h2>1. Get a key</h2>
<p>Sign in on the <a href="/">home page</a>, open For developers, and create an API key. It looks like <code>sk_</code> followed by 40 characters and is shown once. It acts as your account for sealing and batch sealing, nothing else, and you can revoke it at any time.</p>

<h2>2. Seal a file</h2>
<pre>H=$(shasum -a 256 contract.pdf | cut -d' ' -f1)
curl -sS https://seal.extrafemi.com/v1/seal \\
  -H "Authorization: Bearer $SEAL_KEY" -H "Content-Type: application/json" \\
  -d "{\\"h\\":\\"$H\\",\\"title\\":\\"Contract 14\\"}"</pre>
<p>The answer holds the seal (<code>seal.jws</code> is the signed token) and the place it took in the public log. To put the seal inside the file itself, use the library or the web page. For a plain file, keep the seal as a certificate: <code>{"type":"extrafemi-seal-sidecar","file":"contract.pdf","size":12345,"seal":"&lt;jws&gt;"}</code> saved as <code>contract.pdf.seal.json</code>.</p>

<h2>3. Seal many things with one seal</h2>
<p>For readings, records, log lines or files by the thousand, send up to 256 fingerprints (more on a paid plan). One seal covers the Merkle root, and each item comes back with a receipt.</p>
<pre>curl -sS https://seal.extrafemi.com/v1/batch \\
  -H "Authorization: Bearer $SEAL_KEY" -H "Content-Type: application/json" \\
  -d '{"items":[{"h":"&lt;sha256&gt;","ref":"sensor-7/1"},{"h":"&lt;sha256&gt;","ref":"sensor-7/2"}],"title":"Cold room 7"}'</pre>
<p>Keep each receipt with its item. Anyone can later check it offline, with only the public key:</p>
<pre>import { verifyBatchReceipt } from "https://seal.extrafemi.com/batch.js";
const keys = (await (await fetch("https://seal.extrafemi.com/.well-known/seal-keys.json")).json()).keys;
const { ok } = await verifyBatchReceipt(receipt, keys);   // true if the item was in the sealed batch</pre>

<h2>4. Check a file</h2>
<pre>curl -sS "https://seal.extrafemi.com/v1/by-hash?h=$H"
node bin/seal.mjs verify contract.pdf                      # the command line tool, from the repository
node bin/seal.mjs verify photo.jpg --sidecar photo.jpg.seal.json</pre>
<p>Checking is free, needs no key, and works without us: the seal is a standard JWS that any JOSE library verifies with the keys at <a href="/.well-known/jwks.json">/.well-known/jwks.json</a>.</p>

<h2>5. Webhooks</h2>
<p>Add an https address in For developers, and choose events: <code>seal.created</code>, <code>batch.created</code>, <code>seal.revoked</code>. Each delivery is a POST with a JSON body and a header <code>Seal-Signature: t=&lt;unix time&gt;,v1=&lt;hex&gt;</code>, where the hex is HMAC SHA 256 of <code>t + "." + body</code> with your signing secret (shown once). Reject deliveries whose time is more than five minutes old. We try twice and keep the last 30 results.</p>
<pre>import { createHmac, timingSafeEqual } from "node:crypto";
function valid(header, body, secret) {
  const [t, v] = header.split(",").map((x) =&gt; x.split("=")[1]);
  if (Math.abs(Date.now() / 1000 - Number(t)) &gt; 300) return false;
  const want = createHmac("sha256", secret).update(t + "." + body).digest("hex");
  return v.length === want.length &amp;&amp; timingSafeEqual(Buffer.from(v), Buffer.from(want));
}</pre>

<h2>6. A visible QR code and a badge</h2>
<p>Reserve an id (<code>POST /v1/seal/reserve</code>), print <code>https://seal.extrafemi.com/v/&lt;id&gt;</code> as a QR code on the file, fingerprint the finished file, then seal it with <code>{"h": ..., "id": ...}</code>. The library has <code>stampPdf</code> for PDFs. To show status on a web page: <code>&lt;script src="https://seal.extrafemi.com/badge.js" data-seal="S-XXXXXXXXXXXXXXXX"&gt;&lt;/script&gt;</code>, or use the image at <code>/badge/&lt;id&gt;.svg</code>.</p>

<h2>Limits</h2>
<p>20 seals a day per account, or 5 a day for the first 3 days of an account (a batch counts as one), 256 items per batch, 5 API keys and 3 webhooks per account, request bodies up to 64 KB (1 MB for batches). Errors are JSON: <code>{"error": "..."}</code>.</p>
''')

pages['status']=dict(title='Status',desc='Whether Seal is working right now: sealing, checking, the transparency log and its anchors.',kicker='Status',
h1='<span id="head">Checking <em>now.</em></span>',lede='<span id="lede">Asking the service how it is.</span>',
script='<script type="module" src="/status.js"></script>\n',
body='''<div aria-live="polite"><div class="scroll"><table><thead><tr><th>Part</th><th>State</th><th>Detail</th></tr></thead><tbody id="rows"></tbody></table></div>
<p class="cap" id="when"></p></div>
<h2>What the parts are</h2>
<ul><li><strong>Database:</strong> where seals and accounts are kept.</li><li><strong>Signing:</strong> the keys that make seals and sign the log are in place.</li><li><strong>Sign in email:</strong> the service that sends sign in codes is set up. It is not tested from here.</li><li><strong>Transparency log:</strong> the append only record of every seal, and the day of its latest checkpoint.</li><li><strong>Daily anchors:</strong> the outside time stamps and the Bitcoin proof for the latest checkpoint, and any witnesses that co signed it.</li></ul>
<p>If something here is red, checking a file you already hold still works offline with the command line tool, because it needs only the file and the public keys.</p>''')


APPBODY=open('scripts/app-body.html').read()
pages['app']=dict(title='Check or seal a file',desc='Check any file against the public log, or seal one. Free to check, free to seal.',kicker='Seal',
h1='Check a file, or <em>seal one.</em>',lede='Checking is free and needs no account. Sealing needs only an email address.',mainclass='app',
script='<script src="/pdf-lib.min.js"></script>\n<script type="module" src="/app.js"></script>\n',
body='<section class="band light tight" id="tools"><div class="wrap">'+APPBODY+'  </div></section>')

pages['faq']=dict(title='FAQ',desc='How Seal can be checked: the public log, outside time stamps, offline checks, keys, passkeys, reports and standards.',kicker='FAQ',
h1='You do not have to take <em>our word for it.</em>',lede='A seal that only we could confirm would be worth little. These are the parts built so that anyone can check us.',
body="""<details open><summary>A public log</summary><p>Every seal is added to an append only log built as a Merkle tree. Anyone can download all of it and check that nothing was removed or rewritten. A daily copy is kept offsite.</p></details>
<details><summary>Time from outside</summary><p>Each day's log is time stamped by three independent authorities, one of them not RSA based, and anchored to Bitcoin, so the date does not rest on our clock.</p></details>
<details><summary>Check it offline</summary><p>The public keys are published, and they are sealed in the log too. A seal is a standard signed token, so you can check it on your own computer with common tools.</p></details>
<details><summary>Keys kept apart</summary><p>The key that signs seals is not the key that signs the log. An old key stays valid for the seals it made and cannot sign new ones.</p></details>
<details><summary>Passkeys</summary><p>Sign in with your fingerprint, face or device PIN. With a passkey on the account, API keys, webhooks and closing the account need it, so a stolen emailed code is not enough.</p></details>
<details><summary>Reports and takedown</summary><p>Anyone can report a seal that is being used to mislead people. New accounts have a small allowance for their first days, and we can withdraw a seal.</p></details>
<details><summary>Open standards</summary><p>The format follows published standards, listed in the specification, and the system status and security notes are public.</p></details>
<details><summary>Room for witnesses</summary><p>Outside organisations can co sign the log's checkpoints, which makes a quiet rewrite by us detectable. We are looking for them.</p></details>
<p class="cap" style="margin-top: 2rem;">Built on JWS, RFC 8785, RFC 9162, RFC 3161, OpenTimestamps, C2SP signed notes, WebAuthn, W3C DID and Verifiable Credentials, and OpenAPI 3.1. See the <a href="/spec">specification</a>, the <a href="/security">security page</a> and the live <a href="/status">status</a>.</p>""")

pages['developers']=dict(title='For developers',desc='Seal files and batches from your own code, check seals with no key, and get told by webhook.',kicker='For developers',
h1='Seal from <em>your own code.</em>',lede='An API key acts as your account. Seal one file, or up to 256 items in one signature, and get told by webhook. Checking needs no key at all.',
body="""<div class="devgrid" style="align-items: start;">
<div>
<h2>Start here</h2>
<p>Make an API key on the <a href="/app">seal page</a> after you sign in. Send the SHA 256 fingerprint of a file, never the file. The API is described in OpenAPI 3.1, and the guide walks through sealing, batches, webhooks and checking.</p>
<p class="cap">Libraries for JavaScript, Python and Go are built and tested, and will be published soon.</p>
<div class="row-actions"><a class="btn" href="/api">API guide</a><a class="btn ghost" href="/openapi.json">OpenAPI description</a><a class="btn ghost" href="/status">Status</a></div>
</div>
<div class="devpanel" role="img" aria-label="Three example requests: seal a fingerprint, seal a batch, and check a fingerprint">
<p class="c">Seal a file's fingerprint</p><p><b>POST</b> /v1/seal</p><p>Authorization: Bearer sk_<span class="c">your key</span></p><p>{ "h": "<span class="hl">sha256 of the file</span>" }</p><p>&nbsp;</p>
<p class="c">Seal many items with one signature</p><p><b>POST</b> /v1/batch</p><p>{ "items": [ { "h": "<span class="hl">..</span>" }, { "h": "<span class="hl">..</span>" } ] }</p><p>&nbsp;</p>
<p class="c">Check any file, no key needed</p><p><b>GET</b> /v1/by-hash?h=<span class="hl">sha256</span></p>
</div></div>
<h2>What you get</h2>
<ul><li>Batches of up to 256 items under one signature, with a receipt for each item.</li><li>Webhooks when a seal is made or withdrawn, signed so you can trust them.</li><li>Public keys, a public log and checkpoints, so you can check seals without us.</li><li>A command line checker, and the log export, in the project repository.</li></ul>""")

pages['docs']=dict(title='Documentation',desc='Everything about Seal is written down: the specification, the API guide, security, status, privacy and terms.',kicker='Documentation',
h1='Everything is <em>written down.</em>',lede='How a seal is made and checked, how to use the API, and how we protect what you give us.',
body="""<ul class="index">
<li><a href="/spec"><span class="t">Specification</span><span class="d">Exactly how a seal is made, stored, logged and checked, precisely enough to build a verifier.</span></a></li>
<li><a href="/api"><span class="t">API guide</span><span class="d">Seal files and batches from your own code, check seals, and get told by webhook.</span></a></li>
<li><a href="/developers"><span class="t">For developers</span><span class="d">Where to start if you build with Seal.</span></a></li>
<li><a href="/faq"><span class="t">FAQ</span><span class="d">How Seal can be checked by anyone: the log, the time stamps, the keys and the standards.</span></a></li>
<li><a href="/security"><span class="t">Security</span><span class="d">How to report a problem, and how the signing keys are protected.</span></a></li>
<li><a href="/status"><span class="t">Status</span><span class="d">Whether sealing, checking, the log and its anchors are working right now.</span></a></li>
<li><a href="/privacy"><span class="t">Privacy</span><span class="d">What we keep, what we delete each day, and what we never receive.</span></a></li>
<li><a href="/terms"><span class="t">Terms</span><span class="d">Plain terms for a free service.</span></a></li>
</ul>""")

# The checker on its own: what every product's /verify sends people to. It reuses the check card of the app page.
CHECKCARD=re.search(r'<section class="card" id="check".*?</section>', APPBODY, re.S).group(0)
pages['verify']=dict(title='Verify a document',desc='Check any file against the public log: who sealed it, when, and whether it has changed. Free, no account.',kicker='Verify',
h1='Verify a <em>document.</em>',lede='Drop a file to see who sealed it, when, and whether it has changed. Free, with no account.',mainclass='app',
script='<script src="/pdf-lib.min.js"></script>\n<script type="module" src="/app.js"></script>\n',
body='<section class="band light tight" id="tools"><div class="wrap checker"><div id="from" class="from" hidden></div>'+CHECKCARD+'</div></section>')

import sys
FOOTER=open('scripts/footer.html').read()
for name,p in pages.items():
    p.setdefault('script','')
    p.setdefault('mainclass','doc wrap light')
    p['footer']=FOOTER
    open(f'public/{name}.html','w').write(head%p)
print('written', len(pages))
