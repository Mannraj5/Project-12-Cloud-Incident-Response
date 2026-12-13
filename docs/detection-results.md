# Detection results

Generated from `registers/scenarios.yml` by `python -m ir results`. Do not edit by hand.

| # | Technique | ATT&CK | Attack result | Detected by | Minutes to first alert | Minutes to contain | Gap → new rule |
|---|---|---|---|---|---|---|---|
| S1 | `aws.defense-evasion.cloudtrail-stop` | T1685.002 | succeeded | `p9:aws_cloudtrail_logging_tampering`, `guardduty:Stealth:IAMUser/CloudTrailLoggingDisabled` | 4.6 | 28.2 | — |
| S1R | `aws.defense-evasion.cloudtrail-stop` | T1685.002 | blocked | `p9:aws_cloudtrail_logging_tampering` | 10.0 | — | — |
| S2 | `aws.persistence.iam-create-admin-user` | T1136.003 | succeeded | `p9:aws_iam_access_key_created`, `p9:aws_iam_user_created_or_admin_attached` | 23.1 | 4.0 | p9:aws_iam_user_created_or_admin_attached |
| S3 | `aws.persistence.iam-backdoor-user` | T1098.001 | succeeded | `p9:aws_iam_access_key_created` | 31.1 | 2.0 | — |
| S4 | `aws.exfiltration.ec2-share-ebs-snapshot` | T1537 | blocked | gap: — | — | — | p9:aws_ebs_snapshot_or_ami_shared |
| S5 | `aws.credential-access.secretsmanager-batch-retrieve-secrets` | T1555.006 | succeeded | gap: — | — | — | p9:aws_secretsmanager_batch_retrieval |

**4 of 6 detected, 3 gaps turned into new rules.**
