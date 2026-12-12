# Cloud Incident Response Lab (AWS)

[![ci](https://github.com/Mannraj5/Project-12-Cloud-Incident-Response/actions/workflows/ci.yml/badge.svg)](https://github.com/Mannraj5/Project-12-Cloud-Incident-Response/actions/workflows/ci.yml)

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
- Two playbooks ([compromised access key](playbooks/compromised-access-key.md), [logging tampering](playbooks/logging-tampering.md)) and an incident report with an Australian Notifiable Data Breaches assessment.

## Results

> Lab not run yet. This table fills in from [`registers/scenarios.yml`](registers/scenarios.yml).

See [docs/detection-results.md](docs/detection-results.md).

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
  B --> E[P9 Elastic SIEM<br/>10 rules]
  A --> V[(Evidence vault<br/>Object Lock)]
  E --> R[Detection results<br/>+ incident report]
  A --> R
  GD --> R
```

The organisation SCP from Project 8 stays on all the time: Sydney only, and no stopping
or deleting trails in member accounts.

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
| `athena/` | table DDL, attacker timeline, one query per scenario, time-to-contain |
| `modules/key-containment/` | containment Lambda + schedule (Terraform, tests) |
| `modules/evidence-vault/` | Object Lock evidence bucket (Terraform, tests) |
| `infra/mgmt`, `infra/dev` | the two roots I apply |
| `playbooks/` | compromised access key, logging tampering |
| `registers/scenarios.yml` | run log and detection results |
| `ir/` | CLI: results table, evidence manifest and custody log, done check, identifier lint |

## Cost

Target under US$3. GuardDuty runs on its 30-day free trial and is turned off at
teardown. Real spend is recorded here at the end.

## Licence

MIT
