# secure-delivery

**A scanner finding is closed by a commit, not a ticket.**

This repo takes a small Flask API and its Terraform from "first version" to "every scanner clean", one fix per commit. Every exploitable bug gets a regression test that reproduces the attack, and every finding is tracked in a register with a severity, a due date and the commit that closed it.

| | Before | After |
|---|---|---|
| bandit (code) | 11 findings: 4 High, 5 Medium, 2 Low | 0 |
| pip-audit (dependencies) | 43 advisories in 5 packages | 0 |
| checkov (Terraform) | 17 failed checks, incl. a public bucket and `Action: "*"` | 0 failed, 46 passed, 6 skipped with reasons |
| Security regression tests | 0 | 11 (15 tests total) |

Raw scanner output: [`docs/scans/before`](docs/scans/before), [`docs/scans/after`](docs/scans/after). Full register: [`docs/register.md`](docs/register.md).

## Read it commit by commit

```bash
git log --oneline --reverse
```

```text
856df3c Contracts API: first version, before security review
88f7a19 Fix SQL injection in login and contract search (bandit B608)
8bf1a8b Read contract files without a shell and keep them inside uploads (bandit B602, B404)
4095075 Load config with yaml.safe_load (bandit B506)
a8f5f49 Hash passwords with salted scrypt; upgrade old MD5 hashes on login (bandit B324)
219b703 Take the session secret from the environment (bandit B105)
41cad8f Webhooks: verify TLS, https only, no internal addresses (bandit B501, SSRF)
00147fe Turn off the Flask debugger and bind to localhost by default (bandit B201, B104)
8e4959c Bound the webhook timeout to 1-10 seconds (bandit B113)
7d6a8c7 Upgrade all five dependencies to versions with no known vulnerabilities (pip-audit)
7c352d9 Terraform: private, encrypted, logged bucket and a least-privilege role (checkov)
```

Each commit message says what the risk was, how it was exploited, what changed and what is still left. Each security test was run against the code *before* its fix, to confirm it fails there, and then against the fix.

## Things the scanners did not say

The scanners point at a line. Fixing the line properly meant looking around it:

- **Path traversal.** Bandit flagged `shell=True` in the extract endpoint. Removing the shell was not enough: a stored filename of `../secret.txt` still read files outside the upload folder. Paths are now resolved and checked.
- **SSRF.** Bandit flagged `verify=False` on the webhook call. The bigger issue was that the URL came from the user, so the server would call `http://169.254.169.254/` (cloud credentials) or internal hosts. Only https URLs that resolve to public addresses are allowed now, and redirects are not followed.
- **Locking users out.** Replacing MD5 password hashes with scrypt would have broken every existing login. Old hashes verify once and are upgraded on that login, so nobody needs a reset email. The one remaining MD5 call is marked `# nosec` with that reason.
- **The leaked secret.** Moving the key to an environment variable does not un-leak the old one; it is still in git history. The commit says to rotate it, and `.gitleaks.toml` allowlists that one value with the reason.
- **A major upgrade.** Flask 2 to 3 is a breaking release. The test suite is what made it safe to take.

## Vulnerability management

`scripts/triage.py` turns the scans into a register:

- **Severity:** from bandit directly; a known-vulnerable runtime dependency is High until triaged (pip-audit gives no CVSS offline); checkov rules are rated by what they expose (public read is Critical, IAM wildcards High).
- **Due date:** Critical 7 days, High 30, Medium 90, Low 180.
- **Status:** a finding is fixed only when it is gone from the latest scan, and the fixing commit is found with `git log --grep`.
- **Accepted risks:** what is not fixed yet, why, the compensating control, the owner and the review date (DNS rebinding on webhooks, no bucket replication, no event notifications).

```bash
scripts/scan.sh after
python scripts/triage.py docs/scans/before docs/scans/after --found 2026-12-14 > docs/register.md
```

## CI gates

`.github/workflows/security.yml` blocks a merge when any of these fail:

| Job | Fails on |
|---|---|
| tests | any test, including the 11 attack regressions |
| code-scan | bandit, Medium severity or higher |
| dependencies | any known advisory (pip-audit) |
| infrastructure | any failed checkov check |
| secrets | gitleaks, across the full history |

It also runs weekly, because new advisories appear without any code change. Dependabot opens upgrade PRs for pip packages, GitHub Actions and the Terraform provider.

## Terraform, before and after

| Before | After |
|---|---|
| `acl = "public-read"` | public access block on, ACLs disabled |
| no encryption | SSE-KMS with a rotating key |
| no versioning | versioning, old versions expire after 90 days |
| no logging | access logs to a separate bucket |
| role: `Action = "*"`, `Resource = "*"` | `s3:GetObject` and `s3:PutObject` on this bucket, and `kms:Decrypt` / `GenerateDataKey` on this key, nothing else |

## Run it

```bash
pip install -r requirements.txt pytest bandit pip-audit checkov
python -m pytest -q                 # 15 tests
scripts/scan.sh after               # all three scanners
```

## Author

Muhammad Daniyal Mirza. The app and its first version are written for this exercise; the vulnerabilities are the common ones found in real Python services.
