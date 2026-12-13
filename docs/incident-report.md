# Incident report: P12-2026-12-12, adversary simulation in harbourline-dev

| | |
|---|---|
| Report status | Final (cost line completed at teardown) |
| Incident date | 12 December 2026, 06:20 to 11:31 UTC (17:20 to 22:31 AEDT) |
| Account | `harbourline-dev`, member account of my lab organisation, Sydney region plus global IAM |
| Type | Authorised adversary simulation (Stratus Red Team v2.38.2) under written [rules of engagement](rules-of-engagement.md) |
| Handled by | Me, in three roles: red team operator, responder, investigator (separate permission sets) |
| Framework | NIST SP 800-61 Rev. 3 (incident response as part of CSF 2.0) |
| Severity | Treated as High while running; real impact none (lab, fake data only) |

## 1. Summary

I ran five attack techniques against my own Dev account, plus one re-test, and handled each one as an incident: detect, investigate, contain, preserve evidence, clean up. The point was to find out whether the controls I built in Projects 8 to 11 actually stop or catch a real attacker.

Out of six runs, two were stopped by a preventive control, two were contained automatically within 4 minutes, and three had a detection gap that I closed with a new rule the same evening. The most important finding was not an attack that got through: it was that the guardrail SCP I designed in Project 8, and wrote about as a working control in Project 11, had **never been attached**. The first attack (stopping CloudTrail) worked because of that.

| Result | Count | Runs |
|---|---|---|
| Blocked by a preventive control | 2 | S1R (SCP), S4 (EBS default encryption) |
| Contained automatically | 2 | S2 in 4.0 min, S3 in 2.0 min |
| Detected by an existing rule | 4 | S1, S1R, S2 (partly), S3 |
| Not detected at first, new rule written and tested | 3 | S2 (admin user), S4, S5 |
| Personal information exposed | 0 | |

## 2. Scope and safety

- **In scope:** `harbourline-dev` only. Management and Prod accounts were not attacked. No real data: Stratus creates its own fake users, volumes and secrets.
- **Attacker identity:** permission set `p12-RedTeamOperator` (AdministratorAccess, 1 hour sessions), assigned only during the attack window. Responder and investigator used separate permission sets, so every CloudTrail event shows which side made it.
- **Stop conditions:** resources outside Dev, spend over US$3, an unknown identity during a window, or two failed Stratus runs in a row. None was hit.
- **Exception, recorded:** to bootstrap this project I used the management root user one last time to give `alex.admin` the Admin permission set on the management account. It is removed at teardown (section 10).

## 3. Timeline (UTC)

Times come from CloudTrail `eventTime`, the SIEM alert time and the Lambda log. "Alert" means an alert in my Project 9 Elastic SIEM unless it says GuardDuty.

| Time | Run | Event |
|---|---|---|
| 06:20:42 | | Red team window opened |
| 06:28:33 | S1 | Stratus creates its own trail (warm-up) |
| **06:29:50** | **S1** | **`StopLogging` on that trail succeeds.** Expected `AccessDenied` from the SCP |
| 06:34:24 | S1 | Alert: CloudTrail logging stopped, deleted or modified (Critical) |
| 06:40:46 | S1 | GuardDuty `Stealth:IAMUser/CloudTrailLoggingDisabled` (Low) |
| 06:58:02 | S1 | Responder runs `StartLogging`: contained |
| 07:03:16 | S1 | Stratus cleanup, trail and bucket gone |
| about 07:10 | | Root cause found: the guardrail SCP was never attached. SCP attached from `remediation/org-guardrails` |
| **07:14:26** | **S1R** | **Same attack again: `StopLogging` denied by the SCP** (second attempt 07:15:37, also denied) |
| 07:24:24 | S1R | Alert on the denied attempt (Critical) |
| 08:56:53 | S1R | Leftover trail deleted through the break-glass role `OrganizationAccountAccessRole` (alert 09:14:24 and GuardDuty 09:12:48, both expected) |
| **09:01:16** | **S2** | **`CreateUser malicious-iam-user`, then `AttachUserPolicy AdministratorAccess` and `CreateAccessKey`** (09:01:17) |
| 09:05:16 | S2 | Containment Lambda sets the key Inactive and tags the user |
| 09:24:24 | S2 | Alert: IAM access key created (Medium). Nothing for the user or the admin policy |
| 09:29:50 | S2 | User, policy and key deleted |
| 09:59:52 | S2 | New rule 11 imported; first run alerts on `CreateUser` and `AttachUserPolicy` (High) |
| 10:11:01 | S3 | Stratus creates the target user (warm-up) |
| **10:13:15** | **S3** | **`CreateAccessKey` on that user** |
| 10:15:16 | S3 | Containment Lambda sets the key Inactive |
| 10:44:24 | S3 | Alert: IAM access key created (Medium) |
| 10:54:46 | S3 | User and key deleted |
| 10:59:58 | S4 | Stratus creates a 1 GiB volume and a snapshot (warm-up) |
| **11:02:03** | **S4** | **`ModifySnapshotAttribute` to share the snapshot with an outside account fails** (`OperationNotPermitted`: EBS default key) |
| 11:14:39 | S4 | New rule 12 imported; first run alerts on the attempt (High) |
| 11:17:00 | S4 | Volume and snapshot deleted |
| 11:18:39 | S5 | Stratus creates 42 fake secrets (warm-up) |
| **11:19:36** | **S5** | **Five `BatchGetSecretValue` calls return all 42 secrets** |
| 11:23:54 | S5 | New rule 13 imported; first run raises five alerts (High) |
| 11:25:32 | S5 | Secrets deleted; every Stratus technique back to clean |
| about 11:31 | | Red team assignment removed: window closed |

## 4. Detection

| Run | Technique | ATT&CK | First alert | By | Minutes |
|---|---|---|---|---|---|
| S1 | Stop CloudTrail | T1685.002 | 06:34:24 | P9 tampering rule (GuardDuty 6 min later) | 4.6 |
| S1R | Same, SCP attached | T1685.002 | 07:24:24 | P9 tampering rule, on the denied call | 10.0 |
| S2 | Admin IAM user | T1136.003 | 09:24:24 | P9 access key rule, key only | 23.1 |
| S3 | Backdoor access key | T1098.001 | 10:44:24 | P9 access key rule | 31.1 |
| S4 | Share EBS snapshot | T1537 | none | gap → rule 12 | |
| S5 | Bulk secret read | T1555.006 | none | gap → rule 13 | |

Generated detail: [detection-results.md](detection-results.md).

What the numbers mean:

- **The rules are fast; my log pipeline is not.** Every alert fired on the first rule run after the logs were in the SIEM. The minutes above are mostly the time CloudTrail took to deliver (about 5 minutes) plus the time until I synced the logs by hand. S3's 31 minutes is almost all sync delay.
- **GuardDuty caught one technique out of five.** Its only findings were for logging being disabled, at Low severity, 6 minutes after my SIEM. It raised nothing for the new admin user, the backdoor key, the snapshot share or the bulk secret read. A 30-day trial in a new account has no baseline for its anomaly models, so this is not a verdict on GuardDuty in general, but it was not a safety net here.
- **Failed attempts still alert.** S1R and S4 were blocked, and both still produced alerts (S4 after rule 12). An admin-level identity trying to blind the logs or move a disk out is an incident even when it fails.

## 5. Response

| Run | Containment | How | Eradication |
|---|---|---|---|
| S1 | 28.2 min | Manual: `StartLogging` by the responder | Stratus trail and bucket deleted |
| S1R | not needed | The SCP denied the call | Trail deleted through the break-glass role, because the SCP also blocks `DeleteTrail` |
| S2 | **4.0 min** | **Automatic:** `p12-key-containment` set the key Inactive | User, policy and key deleted |
| S3 | **2.0 min** | **Automatic** | User and key deleted |
| S4 | not needed | The share failed | Volume and snapshot deleted |
| S5 | not possible | The secrets had already been read | Secrets deleted (in a real incident: rotate every secret read) |

The containment Lambda runs every 5 minutes, so containment takes 0 to 5 minutes plus the run itself. In both key scenarios it acted **before any alert reached the SIEM**. It only deactivates keys and tags the user; it deletes nothing, so a false positive takes one command to undo.

S5 shows the limit of containment: once a secret value has been returned, nothing can take it back. The response there is rotation, not blocking.

Every cleanup was checked from the responder side afterwards: no IAM users, EBS volumes, snapshots, secrets or non-organisation trails left in Dev.

## 6. Findings and root causes

**F1. The guardrail SCP existed only on paper (High).** The Project 8 SCP (Sydney only, and no stopping or deleting trails) was written but never attached. The organisation had only `FullAWSAccess` and a leave/close-account deny. Project 11's report described the region deny as a compensating control during its scan, which was not true at the time. *Root cause:* the SCP was applied by hand once, never checked afterwards, and no test ever tried the action it was meant to block. *Fixed:* `remediation/org-guardrails` manages it in Terraform, the S1R re-run was denied, and before attaching it I checked the real Dev and Prod logs for calls the region deny would break.

**F2. A CIS hardening setting stopped an exfiltration technique (positive).** EBS default encryption, turned on in Project 11 for a CIS check, uses the AWS managed key `aws/ebs`. Snapshots encrypted with that key cannot be shared with another account, so S4 failed. *Residual risk:* an admin can copy the snapshot under their own KMS key and share the copy. Rule 12 still catches the share.

**F3. Three detection gaps (Medium).** Creating an admin user, sharing a snapshot and reading secrets in bulk raised nothing. Each now has a rule, tested on the real events (rules 11 to 13, [Project 9 PR](https://github.com/Mannraj5/Project-9-Cloud-Detection-Engineering/pull/1)). Two needed pipeline changes: a field mapping for `policyArn`, and a derived field because the shared account ID sits in an array ES|QL cannot search.

**F4. Log delivery is the slowest part of detection (Medium).** Logs are pulled into the SIEM by hand. *Improvement:* an S3 event notification or a scheduled pull every 5 minutes would bring alert times close to CloudTrail's own delivery delay.

**F5. Break-glass worked, but nothing watches it (Low).** The SCP exempts `OrganizationAccountAccessRole`, which only the management account can assume. I used it once, for cleanup, and the tampering rule alerted on what it did. There is no rule for the role being assumed in the first place.

## 7. Evidence

For each run the investigator role copied the CloudTrail files straight from the organisation trail bucket, wrote a SHA-256 manifest and a custody log, and uploaded them to the evidence vault: an S3 bucket with Object Lock in GOVERNANCE mode for 30 days, where only the investigator and admin roles can change locks. CloudTrail log file validation is also on, which gives a second, AWS-signed check.

| Case | Files | Manifest (SHA-256, first 12) | Key events inside |
|---|---|---|---|
| S1 | 9 | `9e83e70afff3` (v2) | `StopLogging` OK, responder `StartLogging` |
| S1R | 27 | `93b27b7e8603` | both denied `StopLogging`, break-glass `DeleteTrail` |
| S2 | 13 | `40c123bb0991` | `CreateUser`, `AttachUserPolicy`, `CreateAccessKey`, Lambda `UpdateAccessKey`, `DeleteUser` |
| S3 | 17 | `1631ed7b0e49` | `CreateUser`, `CreateAccessKey`, Lambda `UpdateAccessKey`, `DeleteUser` |
| S4 | 8 | `6a2c97a599d9` | `CreateSnapshot`, failed `ModifySnapshotAttribute`, deletes |
| S5 | 5 | `d0dff074bcfe` (v2) | 42 `CreateSecret`, 5 `BatchGetSecretValue`, 42 `DeleteSecret` |

`python -m ir verify` reported every case intact. S1 and S5 have a second manifest because the cleanup events arrived after the first collection; the custody log records both hand-overs.

## 8. Notifiable Data Breaches assessment

The lab is not a business and holds no personal information, so the scheme does not apply to it. The assessment below is written as if `harbourline` were a real organisation covered by the Privacy Act 1988 (an APP entity, for example with annual turnover above A$3 million), because that is the question a responder would have to answer.

Under Part IIIC of the Privacy Act, an **eligible data breach** needs all three of:

1. unauthorised access to, unauthorised disclosure of, or loss of personal information the entity holds;
2. that this is likely to result in **serious harm** to one or more of the individuals it is about; and
3. the entity has **not** been able to prevent the likely serious harm with remedial action.

If an entity only *suspects* an eligible breach, it must carry out a reasonable and expeditious assessment and take all reasonable steps to finish it within 30 days. If the breach is eligible, it must notify the OAIC and the affected individuals as soon as practicable.

| Run | Personal information involved? | Unauthorised access or disclosure? | Serious harm likely? | Eligible? |
|---|---|---|---|---|
| S1, S1R | No. Logging metadata only | Logging stopped on one trail for 28 min; the organisation trail kept recording everything | No | **No** |
| S2, S3 | No. The keys were disabled within 4 minutes and never used | No data was read with them | No | **No** |
| S4 | The volume was empty | No. The share failed, nothing left the account | No | **No** |
| S5 | No. 42 Stratus-generated fake secrets | Yes, the values were read by the attacker identity | No personal information, so no harm to individuals | **No** |

**Conclusion: no eligible data breach, no notification.** The suspected-breach assessment was finished on the same day, well inside 30 days.

**What would change the answer.** S5 is the run to watch. If those secrets had been, for example, the password to a customer database, then the attacker could have read customer records. That is *likely* unauthorised access to personal information even with no log showing the database read, because the logs here are management events only and would not show it. The assessment would then turn on what the database holds (identity documents, health or financial data make serious harm likely) and whether rotating the credentials quickly enough counts as remedial action that prevents serious harm. Without evidence that it did, I would treat it as eligible and notify.

## 9. Lessons learned and actions

| # | Action | Finding | Status |
|---|---|---|---|
| 1 | Manage the guardrail SCP in Terraform and test it with a real denied call | F1 | Done |
| 2 | Correct the Project 11 report and risk register about the SCP | F1 | Open (pull request in the P11 repo) |
| 3 | Rules 11 to 13 for admin user, snapshot sharing, bulk secret reads | F3 | Done, P9 PR open |
| 4 | Rule for single `GetSecretValue` reads counted per identity, IaC roles excluded | F3 | Backlog |
| 5 | Alert when `OrganizationAccountAccessRole` is assumed | F5 | Backlog |
| 6 | Automate log delivery into the SIEM | F4 | Backlog |
| 7 | Detect `CopySnapshot` with a customer KMS key followed by a share | F2 | Backlog |
| 8 | Before relying on any preventive control, try the action it is meant to block | F1 | Recorded in design note 4 |
| 9 | Key playbook: step for a stolen Identity Center session | Tabletop | Done |
| 10 | Playbook for exposed secrets: rotation order, accepting an outage, checking whether each secret was used | Tabletop | Backlog |
| 11 | Collect database audit logs as evidence; CloudTrail does not show data reads | Tabletop | Backlog |
| 12 | Out-of-band contact list for responders | Tabletop | Backlog |

The [tabletop exercise](tabletop.md) took the S2 and S5 path one step further, to a database with real customer data, and added actions 9 to 12.

## 10. Cost and teardown

Recorded at teardown from Cost Explorer: see `teardown` in [`registers/scenarios.yml`](../registers/scenarios.yml) and the README. Teardown removes the GuardDuty trial, the containment Lambda, the responder and investigator assignments and the temporary Admin assignment on the management account. The guardrail SCP stays.
