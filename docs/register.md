# Remediation register

Found 2026-12-14. Due dates: Critical 7 days, High 30 days, Medium 90 days, Low 180 days.

| Severity | Count |
|---|---|
| Critical | 1 |
| High | 19 |
| Medium | 7 |
| Low | 6 |

**33 of 33 fixed. 0 open in the latest scan.**

| # | Severity | Tool | Rule | Where | Finding | Due | Status |
|---|---|---|---|---|---|---|---|
| 1 | Critical | checkov | CKV_AWS_20 | `main.tf (aws_s3_bucket.contracts)` | S3 Bucket has an ACL defined which allows public READ access. | 2026-12-21 | fixed in `7c352d9 Terraform: private, encrypted, logged bucket and a least-privilege role (checkov)` |
| 2 | High | bandit | B201 | `app/__init__.py:90` | A Flask app appears to be run with debug=True, which exposes the Werkzeug debugger and allows the execution of arbitrary code. | 2027-01-13 | fixed in `00147fe Turn off the Flask debugger and bind to localhost by default (bandit B201, B104)` |
| 3 | High | bandit | B324 | `app/__init__.py:21` | Use of weak MD5 hash for security. Consider usedforsecurity=False | 2027-01-13 | fixed in `a8f5f49 Hash passwords with salted scrypt; upgrade old MD5 hashes on login (bandit B324)` |
| 4 | High | bandit | B501 | `app/__init__.py:71` | Call to requests with verify=False disabling SSL certificate checks, security issue. | 2027-01-13 | fixed in `41cad8f Webhooks: verify TLS, https only, no internal addresses (bandit B501, SSRF)` |
| 5 | High | bandit | B602 | `app/__init__.py:65` | subprocess call with shell=True identified, security issue. | 2027-01-13 | fixed in `8bf1a8b Read contract files without a shell and keep them inside uploads (bandit B602, B404)` |
| 6 | High | checkov | CKV2_AWS_40 | `main.tf (aws_iam_role_policy.api)` | Ensure AWS IAM policy does not allow full IAM privileges | 2027-01-13 | fixed in `7c352d9 Terraform: private, encrypted, logged bucket and a least-privilege role (checkov)` |
| 7 | High | checkov | CKV2_AWS_6 | `main.tf (aws_s3_bucket.contracts)` | Ensure that S3 bucket has a Public Access block | 2027-01-13 | fixed in `7c352d9 Terraform: private, encrypted, logged bucket and a least-privilege role (checkov)` |
| 8 | High | checkov | CKV_AWS_286 | `main.tf (aws_iam_role_policy.api)` | Ensure IAM policies does not allow privilege escalation | 2027-01-13 | fixed in `7c352d9 Terraform: private, encrypted, logged bucket and a least-privilege role (checkov)` |
| 9 | High | checkov | CKV_AWS_287 | `main.tf (aws_iam_role_policy.api)` | Ensure IAM policies does not allow credentials exposure | 2027-01-13 | fixed in `7c352d9 Terraform: private, encrypted, logged bucket and a least-privilege role (checkov)` |
| 10 | High | checkov | CKV_AWS_288 | `main.tf (aws_iam_role_policy.api)` | Ensure IAM policies does not allow data exfiltration | 2027-01-13 | fixed in `7c352d9 Terraform: private, encrypted, logged bucket and a least-privilege role (checkov)` |
| 11 | High | checkov | CKV_AWS_289 | `main.tf (aws_iam_role_policy.api)` | Ensure IAM policies does not allow permissions management / resource exposure without constraints | 2027-01-13 | fixed in `7c352d9 Terraform: private, encrypted, logged bucket and a least-privilege role (checkov)` |
| 12 | High | checkov | CKV_AWS_290 | `main.tf (aws_iam_role_policy.api)` | Ensure IAM policies does not allow write access without constraints | 2027-01-13 | fixed in `7c352d9 Terraform: private, encrypted, logged bucket and a least-privilege role (checkov)` |
| 13 | High | checkov | CKV_AWS_355 | `main.tf (aws_iam_role_policy.api)` | Ensure no IAM policies documents allow "*" as a statement's resource for restrictable actions | 2027-01-13 | fixed in `7c352d9 Terraform: private, encrypted, logged bucket and a least-privilege role (checkov)` |
| 14 | High | checkov | CKV_AWS_62 | `main.tf (aws_iam_role_policy.api)` | Ensure IAM policies that allow full "*-*" administrative privileges are not created | 2027-01-13 | fixed in `7c352d9 Terraform: private, encrypted, logged bucket and a least-privilege role (checkov)` |
| 15 | High | checkov | CKV_AWS_63 | `main.tf (aws_iam_role_policy.api)` | Ensure no IAM policies documents allow "*" as a statement's actions | 2027-01-13 | fixed in `7c352d9 Terraform: private, encrypted, logged bucket and a least-privilege role (checkov)` |
| 16 | High | pip-audit | flask | `requirements.txt (flask==2.2.2)` | 2 advisories, fixed by 3.1.3 | 2027-01-13 | fixed in `7d6a8c7 Upgrade all five dependencies to versions with no known vulnerabilities (pip-audit)` |
| 17 | High | pip-audit | jinja2 | `requirements.txt (jinja2==3.1.2)` | 5 advisories, fixed by 3.1.6 | 2027-01-13 | fixed in `7d6a8c7 Upgrade all five dependencies to versions with no known vulnerabilities (pip-audit)` |
| 18 | High | pip-audit | pyyaml | `requirements.txt (pyyaml==5.3.1)` | 1 advisories, fixed by 5.4 | 2027-01-13 | fixed in `7d6a8c7 Upgrade all five dependencies to versions with no known vulnerabilities (pip-audit)` |
| 19 | High | pip-audit | requests | `requirements.txt (requests==2.25.1)` | 4 advisories, fixed by 2.33.0 | 2027-01-13 | fixed in `7d6a8c7 Upgrade all five dependencies to versions with no known vulnerabilities (pip-audit)` |
| 20 | High | pip-audit | werkzeug | `requirements.txt (werkzeug==2.2.2)` | 11 advisories, fixed by 3.1.9 | 2027-01-13 | fixed in `7d6a8c7 Upgrade all five dependencies to versions with no known vulnerabilities (pip-audit)` |
| 21 | Medium | bandit | B104 | `app/__init__.py:90` | Possible binding to all interfaces. | 2027-03-14 | fixed in `00147fe Turn off the Flask debugger and bind to localhost by default (bandit B201, B104)` |
| 22 | Medium | bandit | B113 | `app/__init__.py:71` | Call to requests without timeout | 2027-03-14 | fixed in `8e4959c Bound the webhook timeout to 1-10 seconds (bandit B113)` |
| 23 | Medium | bandit | B506 | `app/__init__.py:17` | Use of unsafe yaml load. Allows instantiation of arbitrary objects. Consider yaml.safe_load(). | 2027-03-14 | fixed in `4095075 Load config with yaml.safe_load (bandit B506)` |
| 24 | Medium | bandit | B608 | `app/__init__.py:46` | Possible SQL injection vector through string-based query construction. | 2027-03-14 | fixed in `88f7a19 Fix SQL injection in login and contract search (bandit B608)` |
| 25 | Medium | bandit | B608 | `app/__init__.py:56` | Possible SQL injection vector through string-based query construction. | 2027-03-14 | fixed in `88f7a19 Fix SQL injection in login and contract search (bandit B608)` |
| 26 | Medium | checkov | CKV_AWS_145 | `main.tf (aws_s3_bucket.contracts)` | Ensure that S3 buckets are encrypted with KMS by default | 2027-03-14 | fixed in `7c352d9 Terraform: private, encrypted, logged bucket and a least-privilege role (checkov)` |
| 27 | Medium | checkov | CKV_AWS_21 | `main.tf (aws_s3_bucket.contracts)` | Ensure all data stored in the S3 bucket have versioning enabled | 2027-03-14 | fixed in `7c352d9 Terraform: private, encrypted, logged bucket and a least-privilege role (checkov)` |
| 28 | Low | bandit | B105 | `app/__init__.py:12` | Possible hardcoded password: 'dev-secret-123' | 2027-06-12 | fixed in `219b703 Take the session secret from the environment (bandit B105)` |
| 29 | Low | bandit | B404 | `app/__init__.py:6` | Consider possible security implications associated with the subprocess module. | 2027-06-12 | fixed in `8bf1a8b Read contract files without a shell and keep them inside uploads (bandit B602, B404)` |
| 30 | Low | checkov | CKV2_AWS_61 | `main.tf (aws_s3_bucket.contracts)` | Ensure that an S3 bucket has a lifecycle configuration | 2027-06-12 | fixed in `7c352d9 Terraform: private, encrypted, logged bucket and a least-privilege role (checkov)` |
| 31 | Low | checkov | CKV2_AWS_62 | `main.tf (aws_s3_bucket.contracts)` | Ensure S3 buckets should have event notifications enabled | 2027-06-12 | fixed in `7c352d9 Terraform: private, encrypted, logged bucket and a least-privilege role (checkov)` |
| 32 | Low | checkov | CKV_AWS_144 | `main.tf (aws_s3_bucket.contracts)` | Ensure that S3 bucket has cross-region replication enabled | 2027-06-12 | fixed in `7c352d9 Terraform: private, encrypted, logged bucket and a least-privilege role (checkov)` |
| 33 | Low | checkov | CKV_AWS_18 | `main.tf (aws_s3_bucket.contracts)` | Ensure the S3 bucket has access logging enabled | 2027-06-12 | fixed in `7c352d9 Terraform: private, encrypted, logged bucket and a least-privilege role (checkov)` |

## Accepted risks

Known gaps that are not fixed yet, each with an owner, a reason and a review date.

| ID | Risk | Why it is accepted for now | Compensating control | Owner | Review |
|---|---|---|---|---|---|
| R-01 | Webhook DNS rebinding: the host is checked, then resolved again by `requests`, so it could switch to an internal address in between. | Full fix needs an egress proxy or pinning the checked IP. | https only, no redirects, private and metadata ranges rejected at check time, 10 s timeout. | Daniyal | 2027-03-01 |
| R-02 | No cross-region replication for the contracts bucket (checkov CKV_AWS_144). | One region today; replication doubles storage cost. | Versioning, 90-day old-version retention, KMS encryption. | Daniyal | 2027-03-01 |
| R-03 | No S3 event notifications (CKV2_AWS_62). | Nothing consumes them yet. | Access logs in a separate bucket. | Daniyal | 2027-03-01 |

