# Playbook: compromised or unexpected IAM access key

**Trigger:** P9 `aws_iam_access_key_created` alert, a `p12-key-containment` log line, a
GuardDuty `UnauthorizedAccess:IAMUser/*` or `Persistence:IAMUser/*` finding, or a report
of a leaked key.
**Owner:** on-call responder (`p12-IR-Responder`). **Target time to contain:** 15 minutes.
NIST SP 800-61r3 / CSF 2.0 functions in brackets.

## 1. Triage (Detect, DE.AE)

- [ ] Which user owns the key, who created it, when, from which IP and user agent?
      Use Event history (`CreateAccessKey`) or Athena, `athena/20-scenario-queries.sql`, S2 + S3.
- [ ] IAM is global and its events are logged in `us-east-1`. If the SIEM shows nothing, check that the `us-east-1` logs were synced before deciding there is nothing to see.
- [ ] Is the creator a known automation or a planned change? Check the change log. If yes, close as benign and record why.
- [ ] Is the **user** new too? A `CreateUser` or an `AdministratorAccess` attach just before the key (P9 rule `aws_iam_user_created_or_admin_attached`) means someone is building a backdoor account, not just adding a key. Expect a console password as well.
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
- [ ] If the creator was an Identity Center session that the person says was not them, treat that identity as compromised: remove their assignments, revoke active sessions on each `AWSReservedSSO_*` role they had, reset their password and MFA, and contact them out of band (phone). Added after the tabletop.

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

## Tested in the lab (12 December 2026)

| Run | What happened | Contained | First alert |
|---|---|---|---|
| S2 | New user `malicious-iam-user` with AdministratorAccess and a key | 4.0 min, by the Lambda | 23.1 min, key only |
| S3 | New key on an existing user | 2.0 min, by the Lambda | 31.1 min |

What changed in this playbook afterwards:

- Step 2 really does start with "check the Lambda": in both runs the key was already Inactive before the first alert reached the SIEM.
- In S2 only the key alerted. The admin user and its policy raised nothing until rule 11 was added, so the triage step above now asks whether the user is new.
- GuardDuty (30-day trial) raised no finding for either run. Do not wait for it.
- Eradicate the **user**, not just the key. Without rule 11, an attacker who made the admin user with a console password and no key would not have triggered anything.
