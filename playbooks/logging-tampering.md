# Playbook: CloudTrail logging tampering

**Trigger:** P9 `aws_cloudtrail_logging_tampering` alert (`StopLogging`, `DeleteTrail`,
`UpdateTrail`, `PutEventSelectors`, including **denied** attempts), a GuardDuty
`Stealth:IAMUser/CloudTrailLoggingDisabled` finding, or a CloudTrail delivery gap.
**Owner:** on-call responder. **Treat as High:** someone trying to switch off logging
usually has something else to hide. Look for that something else.

## 1. Triage (Detect, DE.AE)

- [ ] Did it work? `errorcode` = `AccessDenied` means the SCP stopped it. No error means logging really changed.
- [ ] Which trail? The org trail (`harbourline-org-trail`) or a local trail in the member account?
- [ ] Who, from where, and what else did the same identity do in the hour before and after? Run `athena/10-attacker-timeline.sql` on that session.
- [ ] Is the org trail still logging? `aws cloudtrail get-trail-status --name <org trail>` from the management account: `IsLogging: true`, and a recent `LatestDeliveryTime`.

## 2. Contain (Respond, RS.MI)

- [ ] If logging stopped: `aws cloudtrail start-logging --name <trail>` at once (management account for the org trail).
- [ ] Cut the actor's access: remove the permission set assignment, or deactivate the IAM user's keys (see the compromised key playbook). For Identity Center sessions, removing the assignment stops new credentials. Existing role sessions last until they expire (1 h for `p12-RedTeamOperator`).
- [ ] If the attempt was denied, there is no logging gap to fix, but the actor still tried. Contain the identity the same way.

## 3. Find the blind spot (RS.AN)

- [ ] If logging was off: from when to when? Logs for that time are lost from that trail. Check other sources for the same window: the org trail, Event history (90 days, management events), GuardDuty, VPC Flow Logs.
- [ ] Preserve the trail's own events (`StopLogging`, `StartLogging`) and the timeline into the evidence vault with a manifest.

## 4. Eradicate and recover (RS.MI, RC.RP)

- [ ] Remove any trail, event selector or S3 lifecycle change the actor made.
- [ ] Check the trail bucket policy and lifecycle rules have not changed. Compare with the last known good copy.
- [ ] Confirm log file validation is still on: `aws cloudtrail validate-logs` over the incident window.

## 5. Close (Identify, ID.IM)

- [ ] Timeline in the incident report, with the length of any logging gap.
- [ ] Was the preventive control (SCP) enough? If the attempt worked anywhere, write the guardrail change.
- [ ] NDB check: tampering alone is not a breach, but what the actor did during a gap might be.
