# Design notes

The decisions that shaped this project, and what I would change in production.

## 1. Containment polls IAM instead of reacting to the CloudTrail event

The usual pattern is an EventBridge rule on `CreateAccessKey` that starts a Lambda. That
does not work here. IAM is a global service, and its CloudTrail events are recorded in
`us-east-1`: every IAM event in my own Dev logs from Project 9 has `awsRegion: us-east-1`.
The rule would have to live in `us-east-1`, and the Project 8 SCP denies every non-global
service outside Sydney, EventBridge and Lambda included.

I chose not to weaken the region guardrail for this. Instead, EventBridge Scheduler in
Sydney runs a Lambda every 5 minutes. The Lambda calls the global IAM API, which the SCP
allows, and deactivates any key created in the last 15 minutes by a user not on the
allowlist. The cost is up to 5 minutes of extra delay. The gain is that it also catches
keys whose event was never delivered. In S2 the key was set to `Inactive` 4.0 minutes
after the attack.

Correction: when I made this decision, the SCP was not actually attached (S1 found that,
see 4). The reasoning was right about the design and wrong about the live organisation.
Since 2026-12-12 the SCP is attached from `remediation/org-guardrails`, so the region
deny now really does block EventBridge and Lambda in `us-east-1`.

**Production:** allow `events:*` and `lambda:*` in `us-east-1` for one named security
automation role only (an SCP condition on `aws:PrincipalArn`), and react to the event in
seconds. Keep the poller as a backstop.

## 2. Safe automation: dry-run first, a kill switch, nothing deleted

- `mode = "dry-run"` is the default and only logs what it would do. `enforce` is a separate, logged change.
- `enabled = false` disables the schedule with one apply.
- The Lambda only sets keys to `Inactive` and tags the user. It never deletes, so a false positive takes one command to undo.
- Its role can list users and keys, update keys and tag users. It cannot create, delete or attach anything.
- Records hold only the last 4 characters of a key ID.

## 3. Separate identities for attacker, responder and investigator

Three permission sets mean every CloudTrail event shows which side made it
(`AWSReservedSSO_p12-RedTeamOperator_*` vs `AWSReservedSSO_p12-IR-Responder_*`). The
attacker set is assigned only during a window, and the assignment is a Terraform switch.
Without that split, the timeline queries would need guesswork.

Trade-off: the responder set uses `AdministratorAccess` in Dev, because it deploys the
Lambda and GuardDuty and cleans up whatever Stratus made. **Production:** a scoped
responder role (IAM key and user actions, EC2 snapshot permissions, Secrets Manager
rotation) and a separate deploy pipeline for the automation.

## 4. Preventive control first, and what S1 actually showed

The plan: the Project 8 SCP denies `StopLogging`, `DeleteTrail` and `UpdateTrail` in
member accounts, so S1 (`cloudtrail-stop`) should be denied, and the P9 rule should still
alert on the denied call.

What happened: `StopLogging` **succeeded**. The organisation had only `FullAWSAccess` and
a leave/close-account deny attached. The Project 8 guardrail SCP (region deny plus trail
protection) had been written but never attached. The org trail itself was not affected,
because the management account owns it, and P9 alerted in 4.6 minutes. Every earlier
statement that "the SCP blocks this" in my lab was untested until S1.

The fix is `remediation/org-guardrails`: the same two statements, attached at the root,
managed by Terraform with its own state and never destroyed at teardown. Before applying
it I checked Dev and Prod logs for non-Sydney calls by anything other than a global
service; the only ones were `s3:ListMultiRegionAccessPoints` from the Project 11
assessment, now exempt.

S1R re-ran the attack: `StopLogging` was denied by the SCP, and P9 still raised a
Critical alert on the denied call. A blocked tampering attempt is still an incident.

Cleanup: the SCP also stops Stratus deleting its own warm-up trail. Both statements
exempt `OrganizationAccountAccessRole`, the role the management account uses to reach
member accounts. Its trust policy only allows the management account, so it works as
break-glass: the leftover trail was deleted through it, and P9 alerted on that
`DeleteTrail` as well. This replaces the plan to edit the SCP temporarily, which would
have left the organisation unprotected during the edit.

**Production:** test every preventive control with a real attempt before relying on it,
alert on any use of the break-glass role, and require two people to assume it.

## 5. Evidence: Object Lock in GOVERNANCE mode, plus hashes

Copies of the CloudTrail files go to a versioned bucket with Object Lock (30 days,
GOVERNANCE mode). A bucket policy lets only the investigator and admin roles change locks.
A SHA-256 manifest is written before upload, and a custody log records each hand-over.
CloudTrail log file validation is already on for the org trail, which gives a second,
AWS-signed proof.

GOVERNANCE mode can be bypassed with `s3:BypassGovernanceRetention`, and I need that to
tear the lab down. **Production:** COMPLIANCE mode, retention set by the legal hold
policy, and the bucket in a separate forensics or log archive account that the incident's
own admins cannot reach.

## 6. Athena with partition projection and an injected account

No crawler and no `MSCK REPAIR`: the table uses partition projection, and `account` is
an injected partition, so every query must name the account. Athena then reads only the
Dev prefix for one day. The workgroup caps each query at 1 GB scanned (about half a
US cent), so a bad query cannot cost real money.

## Accepted scanner findings

Trivy flags three things that I accept for a lab, each marked inline with the reason:

| Finding | Where | Why accepted |
|---|---|---|
| AVD-AWS-0089 no access logging | evidence vault, Athena results | object reads are not logged; the custody log covers hand-overs. Production: S3 data events on the vault |
| AVD-AWS-0132 no customer managed KMS key | evidence vault (optional input), Athena results | SSE-S3 is on; a CMK costs about US$1 per month and adds nothing to this threat model |
| AVD-AWS-0017 log group not KMS-encrypted | containment Lambda logs | holds user names and 4-character key suffixes only; CloudWatch encrypts at rest by default |

## What I would change in production

- A Log Archive account owns the trail bucket and the evidence vault, not the management account.
- Event-driven containment in `us-east-1` (see 1), with the poller kept as a backstop.
- GuardDuty org-wide with a delegated administrator, not a single-account trial.
- Containment results go to the SIEM and to a ticket, not only to CloudWatch Logs.
