# Cloud Incident Response Lab (AWS)

[![ci](https://github.com/Mannraj5/Project-12-Cloud-Incident-Response/actions/workflows/ci.yml/badge.svg)](https://github.com/Mannraj5/Project-12-Cloud-Incident-Response/actions/workflows/ci.yml)

**Video walkthrough (7 min):** [youtu.be/lYPYW3k95kI](https://youtu.be/lYPYW3k95kI)

[![Video walkthrough: Cloud Incident Response](https://img.youtube.com/vi/lYPYW3k95kI/hqdefault.jpg)](https://youtu.be/lYPYW3k95kI)

**Problem:** detection rules only matter if they catch a real attack, and a responder
only gets good by working real incidents. This lab runs five real AWS attack techniques in
my own Dev account, then detects, investigates, contains and reports on each one,
following NIST SP 800-61 Rev. 3.

**What I built**

- Five attacks with [Stratus Red Team](https://github.com/DataDog/stratus-red-team) under written [rules of engagement](docs/rules-of-engagement.md): logging tampering, an admin backdoor user, a backdoor access key, EBS snapshot exfiltration and bulk secret reads.
- Detection by my [Project 9](https://github.com/Mannraj5/Project-9-Cloud-Detection-Engineering) Elastic rules and a GuardDuty trial, with minutes to alert for each.
- Investigation in Athena over the organisation CloudTrail ([queries](athena/)).
- **Automated containment:** a Lambda that deactivates new, unapproved access keys. It has a dry-run mode, a kill switch, and never deletes anything ([why it polls](docs/design-notes.md#1-containment-polls-iam-instead-of-reacting-to-the-cloudtrail-event)).
- Evidence preserved with S3 Object Lock, SHA-256 manifests and a chain of custody log.
- Two playbooks ([compromised access key](playbooks/compromised-access-key.md), [logging tampering](playbooks/logging-tampering.md)) and an [incident report](docs/incident-report.md) with an Australian Notifiable Data Breaches assessment.

## Results

| # | Attack | Result | First alert | Contained | Gap → new rule |
|---|---|---|---|---|---|
| S1 | Stop CloudTrail logging | succeeded: the guardrail SCP had never been attached | 4.6 min | 28.2 min (logging restarted) | — |
| S1R | Same, after attaching the SCP | **denied**, and still alerted | 10.0 min | nothing to contain | — |
| S2 | Admin IAM user with an access key | succeeded | 23.1 min | **4.0 min, automatic** | rule 11 |
| S3 | Backdoor access key on an existing user | succeeded | 31.1 min | **2.0 min, automatic** | — |
| S4 | Share an EBS snapshot with an outside account | **blocked** by EBS default encryption | none | nothing to contain | rule 12 |
| S5 | Read 42 secrets with `BatchGetSecretValue` | succeeded | none | fake secrets deleted | rule 13 |

Each new rule was imported into the SIEM and alerted on the real attack events on its first
run. Alert times include my manual log sync, which was most of the delay in S2 and S3.

What the runs found:

- **A preventive control that only existed on paper.** The Project 8 SCP that should deny
  stopping trails had never been attached. It is now managed in
  [`remediation/org-guardrails`](remediation/org-guardrails/), and the re-run was denied
  ([design note 4](docs/design-notes.md#4-preventive-control-first-and-what-s1-actually-showed)).
- **A control that worked without being designed for it.** EBS default encryption, turned
  on in Project 11 for a CIS check, uses the AWS managed key, and snapshots encrypted with it
  cannot be shared. S4 failed because of it. An admin could still copy the snapshot under
  their own KMS key and share that.
- **Three detection gaps, three new rules.** Creating an admin user, sharing a snapshot and
  reading secrets in bulk raised nothing. Rules 11 to 13 now cover them
  ([Project 9 PR](https://github.com/Mannraj5/Project-9-Cloud-Detection-Engineering/pull/1)).
- **The automation beat the alert.** The containment Lambda disabled the S2 and S3 keys
  in 4 and 2 minutes, before any alert reached the SIEM.

Full table, generated from [`registers/scenarios.yml`](registers/scenarios.yml):
[docs/detection-results.md](docs/detection-results.md).

## Architecture

```mermaid
flowchart LR
  subgraph Dev["harbourline-dev (Sydney)"]
    S[Stratus Red Team<br/>p12-RedTeamOperator] -->|API calls| AWS[(IAM, EC2,<br/>Secrets Manager,<br/>CloudTrail)]
    SCH[EventBridge Scheduler<br/>every 5 min] --> L[Lambda<br/>p12-key-containment]
    L -->|deactivate key| AWS
    GD[GuardDuty trial]
  end
  AWS -->|org trail| B[(Trail bucket<br/>management account)]
  B --> A[Athena<br/>workgroup p12-ir]
  B --> E[P9 Elastic SIEM<br/>13 rules]
  A --> V[(Evidence vault<br/>Object Lock)]
  E --> R[Detection results<br/>+ incident report]
  A --> R
  GD --> R
```

The organisation guardrail SCP stays on all the time: Sydney only (global services
excepted), and no stopping or deleting trails in member accounts. Project 8 designed it;
S1 showed it had never been attached; [`remediation/org-guardrails`](remediation/org-guardrails/)
attaches it now, with the management account's `OrganizationAccountAccessRole` as the
only break-glass exception.

## Presentation

The slides, 11 in total, with the talk track in the speaker notes:
[cloud-incident-response.pptx](docs/presentation/cloud-incident-response.pptx).
GitHub can't preview PowerPoint files: open the link and click **Download raw file**
(the download icon at the top right of the file view). The recorded version is the [video walkthrough](https://youtu.be/lYPYW3k95kI).

## Run it

```powershell
python -m venv .venv; .venv\Scripts\pip install -r requirements-dev.txt
python -m pytest -q                       # Lambda logic, register, evidence hashing
terraform -chdir=modules/key-containment test   # mocked AWS, no credentials
python -m ir results                      # rebuild the detection results table
python -m ir done                         # definition of done check
```

The full lab, including the AWS steps, is in [docs/lab-guide.md](docs/lab-guide.md).

## Repo map

| Path | What |
|---|---|
| `docs/rules-of-engagement.md` | scope, techniques, stop conditions, rollback |
| `docs/lab-guide.md` | every step, in order |
| `docs/design-notes.md` | the decisions and what I would change in production |
| `docs/threat-model.md` | STRIDE for the lab itself |
| `docs/incident-report.md` | the incident report: timeline, detection, response, findings, NDB assessment |
| `docs/tabletop.md` | tabletop exercise: the same attack path reaching real customer data |
| `docs/presentation/` | slide deck with the talk track in the notes |
| `athena/` | table DDL, attacker timeline, one query per scenario, time-to-contain |
| `modules/key-containment/` | containment Lambda + schedule (Terraform, tests) |
| `modules/evidence-vault/` | Object Lock evidence bucket (Terraform, tests) |
| `infra/mgmt`, `infra/dev` | the two roots I apply |
| `remediation/org-guardrails/` | the guardrail SCP that S1 found missing (kept after teardown) |
| `playbooks/` | compromised access key, logging tampering |
| `registers/scenarios.yml` | run log and detection results |
| `ir/` | CLI: results table, evidence manifest and custody log, done check, identifier lint |

## Cost

Target under US$3. GuardDuty runs on its 30-day free trial and is turned off at
teardown. Real spend is recorded here at the end.

## Licence

MIT
