# Supply chain and account safety

How Seal is released, and the settings that make it hard to attack. This follows from the 2026 incidents in
`docs/incidents.md`: stolen publishing tokens, hijacked GitHub Actions, and breached support processes.

## What the release workflow does

`.github/workflows/release.yml` runs when a tag such as `v0.1.0` is pushed.

1. **test**: the whole test suite, the Python tests and the Go tests.
2. **build**: checks the tag matches the version inside the npm and Python packages, checks the committed package is exactly
   what the source builds (`npm run package`), builds the npm tarball and the Python wheel and source archive, and writes
   `SHA256SUMS`.
3. **release**: makes a GitHub release holding all of it. If the `release` environment has a `SEAL_API_KEY` secret, each file is
   also sealed with Seal itself and a `.seal.json` certificate is added, so a download can be checked against the public log.
4. **publish-npm** and **publish-pypi**: only when the repository variable `PUBLISH_PACKAGES` is `true`. They use short lived
   trusted publishing credentials. No npm or PyPI token is stored anywhere.

Every action is pinned to a commit hash (the version is in a comment). Dependabot proposes updates, and its cooldown means a new
release is not picked up for a week. `npm ci --ignore-scripts` is used everywhere, so a dependency cannot run code on install.

## One time setup (you)

**GitHub, in the repository settings**
- Environments: create `release` and `pypi`. Add yourself as a required reviewer on both, so every release waits for you.
  (Required reviewers on private repositories need a paid GitHub plan.)
- Branch protection on `main`: require pull requests and the `test` check. Protect tags matching `v*` so only you can create them.
- Turn on two factor authentication with a security key for the account, and use a passkey or key for npm, PyPI and Cloudflare too.

**npm**
- Create the organisation `extrafemi-ai` (free for public packages).
- npm needs a package to exist before it can trust a workflow, so publish `0.1.0` by hand once, from your machine, with your
  two factor code: `cd packages/seal && npm publish --access public`.
- Then, on npmjs.com, open the package, Settings, Trusted publisher, and add GitHub Actions: repository
  `obasaolorunfemi-ai/seal`, workflow `release.yml`, environment `release`.
- From then on, set the repository variable `PUBLISH_PACKAGES` to `true` and push a tag.
- npm provenance (a signed statement of where a package was built) is added automatically, but only for a public repository.

**PyPI**
- Create the account (two factor on), then, under Publishing, add a pending publisher for the project `extrafemi-seal`:
  owner `obasaolorunfemi-ai`, repository `seal`, workflow `release.yml`, environment `pypi`.

**Go**
- Go modules are fetched from the repository, so the repository must be public. Tag the subfolder module separately:
  `git tag go/v0.1.0 && git push origin go/v0.1.0`.

## Accounts that can change Seal

Whoever controls these controls Seal. Protect each with a hardware security key or passkey, never SMS, and keep recovery codes
offline.

| Account | What it can do |
|---|---|
| Cloudflare | deploy the Worker, read and set secrets, change DNS, read the database |
| GitHub | change the code and the release workflow |
| npm and PyPI | publish the libraries |
| The domain registrar for extrafemi.com | move the domain |
| Resend | read the sending address of every sign in code in flight, and send mail as Seal |
| Netlify (SignSecure, Fieldstone) | hold product keys |

The signing keys are Worker secrets, never in CI. Deploys run from your machine with `wrangler`, so no Cloudflare token sits in
GitHub.

## When something looks wrong

- A leaked or suspect publishing credential: revoke it at npm or PyPI, then check the release list for versions you did not make.
- A suspect signing key: follow "Withdrawing a key" in `docs/keys.md`. Practise it once on a spare key (`notAfter`, deploy, check that a
  later seal is refused), so the first time is not during an incident.
- A product key leaked: change it with `wrangler secret put KEY_<PRODUCT>` and in the product's own settings.
- The operator can withdraw any seal: `POST /v1/admin/revoke` with `Authorization: Bearer <ADMIN_KEY>` and `{ p, id, reason }`.
  Set `ADMIN_KEY` (24 or more random characters) with `wrangler secret put ADMIN_KEY`. Reports arrive in the `reports` table:
  `npx wrangler d1 execute seal --remote --command "SELECT * FROM reports ORDER BY id DESC LIMIT 20"`.
