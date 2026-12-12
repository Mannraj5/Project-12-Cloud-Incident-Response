# Threat model of the lab itself (STRIDE)

What could go wrong because this lab exists, and what stops it.

| STRIDE | Threat | Control |
|---|---|---|
| Spoofing | Someone uses the attacker permission set outside a window | Assigned only while `red_team_active = true`; 1 h sessions; Entra MFA on `alex.admin`; P9 alerts on assignment changes |
| Spoofing | Stratus test user's access key is stolen and used | Containment Lambda deactivates it within one interval; the user is deleted at cleanup; the key is never written to disk or to the repo |
| Tampering | Attacker (or a mistake) changes the org trail | SCP denies `StopLogging`, `DeleteTrail`, `UpdateTrail` in member accounts; the org trail is owned by the management account; log file validation is on |
| Tampering | Evidence changed after collection | Object Lock (30 days); bucket policy limits lock changes to custodians; SHA-256 manifest and custody log |
| Repudiation | Unclear whether an action came from the test or from a responder | Separate permission sets per role; run log with windows; CloudTrail session names |
| Information disclosure | Account IDs, IPs, key IDs or bucket names published in the repo | `python -m ir lint` and gitleaks in CI; real values only in gitignored `*.tfvars`, `cases/`, `stratus-output/`; Lambda logs show 4 characters of a key |
| Information disclosure | S4 snapshot shared outside the organisation | Snapshot of an empty Stratus volume; shared with Stratus's fixed fake account ID, not made public; removed at cleanup |
| Denial of service | Containment deactivates a key that is needed | Dry-run default; allowlist and exempt tag; deactivate, never delete; kill switch |
| Denial of service (cost) | Runaway spend: GuardDuty after the trial, forgotten resources, big Athena scans | Budget alert US$5; calendar reminder; teardown checklist in `python -m ir done`; Athena 1 GB cap per query |
| Elevation of privilege | Lambda role abused to change IAM | Role can only list, update key status and tag users; trust limited to Lambda in this account (`aws:SourceAccount`) |
| Elevation of privilege | Stratus creates an admin user that survives cleanup | Cleanup verification commands in the lab guide; `cleanup_verified` must be true for `done` |
