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
- [ ] If the call was **not** denied, check that the guardrail SCP is actually attached: `aws organizations list-policies-for-target --target-id <root id> --filter SERVICE_CONTROL_POLICY` from the management account. In S1 it was not.

## 2. Contain (Respond, RS.MI)

- [ ] If logging stopped: `aws cloudtrail start-logging --name <trail>` at once (management account for the org trail).
- [ ] Cut the actor's access: remove the permission set assignment, or deactivate the IAM user's keys (see the compromised key playbook). For Identity Center sessions, removing the assignment stops new credentials. Existing role sessions last until they expire (1 h for `p12-RedTeamOperator`).
- [ ] If the attempt was denied, there is no logging gap to fix, but the actor still tried. Contain the identity the same way.

## 3. Find the blind spot (RS.AN)

- [ ] If logging was off: from when to when? Logs for that time are lost from that trail. Check other sources for the same window: the org trail, Event history (90 days, management events), GuardDuty, VPC Flow Logs.
- [ ] Preserve the trail's own events (`StopLogging`, `StartLogging`) and the timeline into the evidence vault with a manifest.

## 4. Eradicate and recover (RS.MI, RC.RP)

- [ ] Remove any trail, event selector or S3 lifecycle change the actor made. The SCP blocks `DeleteTrail` for everyone in member accounts, so delete the actor's trail through the break-glass role `OrganizationAccountAccessRole` (profile `p12-breakglass-dev`). That delete alerts too: note it as planned.
- [ ] Check the trail bucket policy and lifecycle rules have not changed. Compare with the last known good copy.
- [ ] Confirm log file validation is still on: `aws cloudtrail validate-logs` over the incident window.

## 5. Close (Identify, ID.IM)

- [ ] Timeline in the incident report, with the length of any logging gap.
- [ ] Was the preventive control (SCP) enough? If the attempt worked anywhere, write the guardrail change.
- [ ] NDB check: tampering alone is not a breach, but what the actor did during a gap might be.

## Tested in the lab (12 December 2026)

| Run | What happened | First alert | Contained |
|---|---|---|---|
| S1 | `StopLogging` on a trail the attacker created **succeeded**: the SCP was not attached | 4.6 min (GuardDuty Low, 10.9 min) | 28.2 min, `StartLogging` |
| S1R | Same call after attaching the SCP: **denied** twice | 10.0 min, on the denied call | nothing to contain |

What changed in this playbook afterwards:

- Triage now checks that the SCP is attached, not just that the call failed. "The SCP would have stopped it" had never been tested before S1.
- The blind spot in S1 was only the attacker's own trail. The organisation trail, owned by the management account, recorded every call. Check which trail was hit before treating it as a logging gap.
- Clean-up of the attacker's trail needs the break-glass role, and creates an expected alert. Write it down before you do it.
