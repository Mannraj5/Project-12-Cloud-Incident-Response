# Lab guide

Step by step, in the order I ran it. Every attack runs in `harbourline-dev`, Sydney.
Times are UTC in the run log. Real account IDs, bucket names and key IDs stay in
gitignored files (`*.tfvars`, `cases/`, `stratus-output/`).

## 0. Before the first session

1. Budget alert at US$5 is on (Project 8).
2. Install Stratus Red Team v2.38.2 on Windows into `D:\Tools\stratus`:
   - download `stratus-red-team_Windows_x86_64.tar.gz` and `checksums.txt` from the GitHub release
   - check the hash: `Get-FileHash .\stratus-red-team_Windows_x86_64.tar.gz -Algorithm SHA256` must match the line in `checksums.txt`
   - `tar -xzf stratus-red-team_Windows_x86_64.tar.gz`, then `.\stratus.exe version`
   - Stratus downloads its own Terraform on first warm-up, into `%USERPROFILE%\.stratus-red-team`
3. P9 SIEM running (WSL2, Elastic) with the 10 rules imported. Note the rule names for the results table.

## 1. Bootstrap (management account, one time)

1. Give `alex.admin` the temporary `Admin` permission set on the management account (as in P11) and add a CLI profile `p12-admin-mgmt`.
2. `cd infra/mgmt`, copy `terraform.tfvars.example` to `terraform.tfvars` and fill it in.
3. `terraform init`, `terraform plan -out p12-mgmt.tfplan`, check the plan, then `terraform apply p12-mgmt.tfplan`.
   This creates three permission sets (`p12-RedTeamOperator`, `p12-IR-Responder`, `p12-IR-Investigator`), the responder and investigator assignments, the evidence vault and the Athena workgroup.
4. Changing assignments later (opening and closing an attack window) also needs admin rights in the management account. Keep the temporary `Admin` assignment only for the length of a lab session, and remove it at the end of every session. The P11 weekly Prowler scan (CIS 2.14) flags an `AWSReservedSSO_Admin` role if one is left behind.
5. Add CLI profiles: `p12-redteam-dev`, `p12-responder-dev`, `p12-investigator-mgmt`.

## 2. Defences on (Dev)

1. `cd infra/dev`, fill `terraform.tfvars` (`guardduty_enabled = true`, `containment_mode = "dry-run"`).
2. Plan and apply with `p12-responder-dev`.
3. Calendar reminder: GuardDuty trial ends 30 days after this apply. Disable it 3 days before.
4. Check the Lambda runs every 5 minutes. CloudWatch log group `/aws/lambda/p12-key-containment` shows a run with `actions: []`.
5. In Athena (workgroup `p12-ir`, profile `p12-investigator-mgmt`), run `athena/00-create-table.sql` with the real bucket and org ID.

## 3. Attack window (one technique at a time)

```powershell
# management: open the window
terraform -chdir=infra/mgmt apply -var red_team_active=true
aws sso login --profile p12-redteam-dev
$env:AWS_PROFILE = "p12-redteam-dev"; $env:AWS_REGION = "ap-southeast-2"
stratus warmup   aws.persistence.iam-create-admin-user
stratus detonate aws.persistence.iam-create-admin-user
stratus status
```

Write `window` start and `detonated_at` (the time `detonate` returned) in `registers/scenarios.yml`.
Then switch to the defender side and do not touch the attacker profile until cleanup.

Order I used, and the containment mode for each:

| # | Technique | Containment mode |
|---|---|---|
| S1 | `aws.defense-evasion.cloudtrail-stop` | dry-run |
| S2 | `aws.persistence.iam-create-admin-user` | **enforce** |
| S3 | `aws.persistence.iam-backdoor-user` | **enforce** |
| S4 | `aws.exfiltration.ec2-share-ebs-snapshot` | dry-run |
| S5 | `aws.credential-access.secretsmanager-batch-retrieve-secrets` | dry-run |

Switch modes with `terraform -chdir=infra/dev apply -var containment_mode=enforce`, and log the switch.

### S1 note: the trail Stratus cannot delete

S1 warm-up creates a trail in Dev and detonation calls `StopLogging`. The guardrail SCP
(`remediation/org-guardrails`) denies `StopLogging`, `DeleteTrail`, `UpdateTrail` and
`PutEventSelectors`, so the attack is blocked, and then `stratus cleanup` is blocked too.
The warm-up trail is left behind.

(In the first run, S1, the SCP had never been attached, so the attack and the cleanup
both worked. See `design-notes.md`, decision 4.)

How it is handled:

1. Note the trail name from `stratus status` or the CloudTrail console. It starts with `stratus-red-team`.
2. Delete it through the break-glass role, which the SCP exempts. The profile
   `p12-breakglass-dev` assumes `OrganizationAccountAccessRole` in Dev from the
   management Admin session:
   `aws cloudtrail delete-trail --name <trail> --region ap-southeast-2 --profile p12-breakglass-dev`
3. `stratus cleanup aws.defense-evasion.cloudtrail-stop` as the red team, which now only removes the bucket and its own state.
4. Confirm only the organisation trail is left and no `stratus` bucket exists.
5. P9 `aws_cloudtrail_logging_tampering` alerts on the break-glass `DeleteTrail`. Record it as an expected alert from planned cleanup.

## 4. Investigate

1. **Event history** (Dev console, `p12-responder-dev`): fastest first look. Filter on the user name or the event name.
2. **Athena** (`p12-investigator-mgmt`): `athena/10-attacker-timeline.sql` for the full timeline, then the scenario query in `athena/20-scenario-queries.sql`. Logs reach the bucket about 5 to 15 minutes after the call.
3. **P9 SIEM**: sync and ingest the Dev logs as in P9, then check Alerts. Record each alert's time in `detections`.
   IAM is a global service and its events are logged in `us-east-1`, so sync the Dev
   `us-east-1` folder as well as `ap-southeast-2`, or S2 and S3 show nothing.
4. **GuardDuty** (Dev console): note any finding type and time. Record it as `{by: guardduty:<FindingType>, alert_at: ...}`.
5. Export the timeline CSV from Athena into `cases/<id>/` (gitignored).

## 5. Preserve evidence

```powershell
aws s3 cp s3://<trail-bucket>/AWSLogs/<org-id>/<dev-account>/CloudTrail/us-east-1/2026/12/13/ cases/S2/cloudtrail/ --recursive --profile p12-investigator-mgmt
python -m ir manifest cases/S2 --case P12-S2 --collector p12-IR-Investigator --source "org trail, Dev, 2026-12-13"
aws s3 cp cases/S2 s3://p12-ir-evidence-<mgmt-account>/S2/ --recursive --profile p12-investigator-mgmt
python -m ir custody cases/S2 --action "uploaded to evidence vault" --who p12-IR-Investigator
```

To check it later, download into an empty folder and run `python -m ir verify <folder>`.
`aws s3api get-object-retention` on any file shows the lock date.

## 6. Contain, eradicate, recover

Follow the playbook for the scenario (`playbooks/`). For S2 and S3, first check whether
the Lambda already deactivated the key. The `seconds_to_contain` query in
`athena/20-scenario-queries.sql` gives the number. Record `contained_at`.

## 7. Cleanup and verify

```powershell
$env:AWS_PROFILE = "p12-redteam-dev"
stratus cleanup <technique>
# management: close the window
terraform -chdir=infra/mgmt apply -var red_team_active=false
```

Verify cleanup with the responder profile. Each command should return nothing created by Stratus:

```powershell
aws iam list-users --query "Users[?starts_with(UserName,'stratus')].UserName"
aws ec2 describe-snapshots --owner-ids self --query "Snapshots[].SnapshotId"
aws ec2 describe-volumes --query "Volumes[].VolumeId"
aws secretsmanager list-secrets --query "SecretList[].Name"
aws cloudtrail describe-trails --query "trailList[?HomeRegion=='ap-southeast-2' && !IsOrganizationTrail].Name"
```

Set `cleanup_verified: true` for the scenario.

## 8. Teardown (end of project)

1. `stratus cleanup --all`, then the checks in section 7.
2. `terraform -chdir=infra/dev apply -var guardduty_enabled=false -var containment_enabled=false`, then `terraform destroy`.
3. Remove the red team assignment (`red_team_active=false`). Keep the investigator assignment until the evidence has been reviewed.
4. Evidence vault: objects stay locked for 30 days. After that, `terraform -chdir=infra/mgmt destroy`.
5. Cost Explorer: filter on the dates and the `project` tag. Record `cost_usd`.
6. `python -m ir done` must pass.
