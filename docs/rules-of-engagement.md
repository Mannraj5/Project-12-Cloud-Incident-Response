# Rules of engagement

Signed off by the account owner (me) before any technique is run. If anything happens that
is not on this page, stop, run the rollback plan and write it down.

## Scope

| Item | In scope | Out of scope |
|---|---|---|
| AWS account | `harbourline-dev` (member account of my own lab organisation) | management account, `harbourline-prod`, any account I do not own, any Deakin system or tenant |
| Region | Sydney (`ap-southeast-2`) plus global IAM | every other region (the SCP blocks them anyway) |
| Identity used to attack | permission set `p12-RedTeamOperator` (AdministratorAccess, 1 h sessions), assigned to `alex.admin` on Dev only for the attack window | any other identity, any long-lived access key |
| Identity used to respond | permission set `p12-IR-Responder` on Dev, `p12-IR-Investigator` on management (Athena, evidence bucket) | the attacker identity, root |
| Tool | Stratus Red Team v2.38.2 (Datadog, open source), checksum checked before first use | any other offensive tool |
| Data | only what Stratus creates (fake secrets, empty EBS volume, test IAM users) | real personal data of any kind |

## Techniques

| # | Stratus ID | ATT&CK | What it does | Expected outcome |
|---|---|---|---|---|
| S1 | `aws.defense-evasion.cloudtrail-stop` | T1685.002 (was T1562.008) | creates its own trail, then calls `StopLogging` | **denied** by the `ProtectAuditTrail` SCP; P9 rule should still alert on the denied call. Actual: succeeded, the SCP had never been attached. Fixed and re-run as S1R: denied and alerted |
| S2 | `aws.persistence.iam-create-admin-user` | T1136.003, T1098 | new IAM user with `AdministratorAccess` and an access key | succeeds; containment Lambda should deactivate the key |
| S3 | `aws.persistence.iam-backdoor-user` | T1098.001 | new access key on an existing user | succeeds; P9 access key rule + containment |
| S4 | `aws.exfiltration.ec2-share-ebs-snapshot` | T1537 | shares an EBS snapshot with an outside account ID | succeeds; likely no P9 rule (expected gap) |
| S5 | `aws.credential-access.secretsmanager-batch-retrieve-secrets` | T1555.006 | creates many secrets, reads them in batches | succeeds; likely no P9 rule (expected gap) |

The outside account in S4 is a fixed fake ID chosen by Stratus. No data leaves my
organisation: the snapshot is of an empty volume.

## Time window

Each technique runs inside a session I announce in the run log (`registers/scenarios.yml`,
field `window`), from the start of warm-up to the end of cleanup. Outside a window the
`p12-RedTeamOperator` assignment is removed.

## Guardrails during the test

- AWS Budgets alert at US$5 stays on.
- GuardDuty 30-day trial in Dev only. Calendar reminder 3 days before the trial ends; disabling it is part of teardown.
- The containment Lambda starts in `dry-run`. It moves to `enforce` only for S2 and S3, and the switch is logged.
- Nothing is made public: the SCPs and S3 Block Public Access stay on. S4 shares with one named fake account, not with "all".

## Stop conditions

Stop and roll back at once if any of these happen:

1. A resource appears in any account other than Dev.
2. Cost Explorer or the budget shows more than US$3 for the project.
3. A real alert from outside the test (unknown identity, unknown IP) shows up during a window.
4. Stratus warm-up or cleanup fails twice in a row.

## Rollback plan

1. `stratus cleanup <technique>` (or `stratus cleanup --all`).
2. Check by hand that nothing is left. List IAM users, access keys, EBS volumes, snapshots, secrets and trails (`docs/lab-guide.md`, section "Verify cleanup").
3. Set the containment schedule to `enabled = false` if it misbehaves.
4. Remove the `p12-RedTeamOperator` assignment.
5. Record what happened in the run log and the incident report.

Known exception: S1's own trail cannot be deleted by `stratus cleanup` once the SCP is
attached, because the SCP also denies `DeleteTrail`. It is deleted through the break-glass
role `OrganizationAccountAccessRole`, which the SCP exempts (lab guide, S1 note).
