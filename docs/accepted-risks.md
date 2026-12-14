## Accepted risks

Known gaps that are not fixed yet, each with an owner, a reason and a review date.

| ID | Risk | Why it is accepted for now | Compensating control | Owner | Review |
|---|---|---|---|---|---|
| R-01 | Webhook DNS rebinding: the host is checked, then resolved again by `requests`, so it could switch to an internal address in between. | Full fix needs an egress proxy or pinning the checked IP. | https only, no redirects, private and metadata ranges rejected at check time, 10 s timeout. | Daniyal | 2027-03-01 |
| R-02 | No cross-region replication for the contracts bucket (checkov CKV_AWS_144). | One region today; replication doubles storage cost. | Versioning, 90-day old-version retention, KMS encryption. | Daniyal | 2027-03-01 |
| R-03 | No S3 event notifications (CKV2_AWS_62). | Nothing consumes them yet. | Access logs in a separate bucket. | Daniyal | 2027-03-01 |
