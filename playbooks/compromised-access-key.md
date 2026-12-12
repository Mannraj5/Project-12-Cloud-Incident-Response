# Playbook: compromised or unexpected IAM access key

**Trigger:** P9 `aws_iam_access_key_created` alert, a `p12-key-containment` log line, a
GuardDuty `UnauthorizedAccess:IAMUser/*` or `Persistence:IAMUser/*` finding, or a report
of a leaked key.
**Owner:** on-call responder (`p12-IR-Responder`). **Target time to contain:** 15 minutes.
NIST SP 800-61r3 / CSF 2.0 functions in brackets.

## 1. Triage (Detect, DE.AE)

- [ ] Which user owns the key, who created it, when, from which IP and user agent?
      Use Event history (`CreateAccessKey`) or Athena, `athena/20-scenario-queries.sql`, S2 + S3.
- [ ] Is the creator a known automation or a planned change? Check the change log. If yes, close as benign and record why.
- [ ] Was the key **used**? Run the `useridentity.accesskeyid` query. Any call made with the key means real exposure.
- [ ] What can the key do? `aws iam list-attached-user-policies`, `list-user-policies`, `list-groups-for-user`.

Severity: High if the user has admin or IAM write rights, or the key was used from an
unknown IP. Medium otherwise.

## 2. Contain (Respond, RS.MI)

- [ ] Check whether `p12-key-containment` already set the key to Inactive (user tag `p12-contained-at`).
- [ ] If not: `aws iam update-access-key --user-name <u> --access-key-id <k> --status Inactive`
- [ ] Block the user until the review is done: attach an inline deny-all policy (`AWSDenyAll` managed policy).
- [ ] If the user has a console password: `aws iam delete-login-profile --user-name <u>`.
- [ ] If the key was used to assume roles, revoke those sessions too: IAM console, role, "Revoke active sessions" (adds a deny for tokens issued before now).

Deactivate first, delete later. An inactive key can be turned back on if this was a
false positive, and its ID stays visible in CloudTrail.

## 3. Preserve evidence (RS.AN)

- [ ] Copy the CloudTrail files for the window (both `us-east-1` for IAM and `ap-southeast-2`) into `cases/<id>/`.
- [ ] `python -m ir manifest cases/<id> ...` then upload to the evidence vault and add a custody line.

## 4. Eradicate (RS.MI)

- [ ] Look for persistence added with the key: new users, keys, login profiles, roles, trust policy changes, Lambda functions. Use the attacker timeline query.
- [ ] Delete the key and any persistence found: `delete-access-key`, `detach-user-policy`, `delete-user`.

## 5. Recover (Recover, RC.RP)

- [ ] If the key was legitimate, issue a new one through the approved path. Better still, move the workload to a role or OIDC.
- [ ] Confirm no calls with the old key after containment (re-run the usage query 1 hour later).

## 6. Close (Identify, ID.IM)

- [ ] Timeline, root cause and impact in the incident report.
- [ ] Notifiable Data Breaches check: was personal information accessed or likely to be accessed, and is serious harm likely? Record the answer and the reason.
- [ ] Lessons learned: new detection rule, SCP or permission change? Add it to the improvement list.
