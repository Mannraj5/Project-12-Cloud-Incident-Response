# Tabletop exercise: leaked key, stolen secrets, real customer data

A discussion exercise that takes the lab one step further than it could safely go. In the
lab every secret was fake. Here, the same attack path reaches a database with real
customer records, so the containment, evidence and Notifiable Data Breaches decisions
actually matter.

| | |
|---|---|
| Format | Facilitator reads each inject; the responder answers the questions before the next one. About 45 minutes |
| Roles | Facilitator, responder (on call), privacy officer, executive (one person may play several) |
| Materials | The two [playbooks](../playbooks/), the [incident report](incident-report.md), `athena/` queries |
| Goal | Test the playbooks on a case the lab could not run, and practise the NDB decision under time pressure |

## Setting

`harbourline` runs a booking app on AWS in Sydney. The app's database holds about 18,000
customer records: name, email, phone, date of birth and booking history. About 2,000 of
them also hold a driver licence number, kept for vehicle hire. The database password sits
in Secrets Manager as `prod/bookings/db`. Everything else is as in the lab: the guardrail
SCP, the P9 SIEM with 13 rules, the containment Lambda in **enforce** mode in Prod.

## Inject 1: Friday 16:40. A key is created

The SIEM raises **AWS IAM User Created or AdministratorAccess Attached** (High) and, a few
minutes later, **AWS IAM Access Key Created** (Medium). A user `svc-backup-2` was created at
16:22 by the Identity Center session of a developer, Sam, and given AdministratorAccess.
The containment Lambda log shows the new key was set to Inactive at 16:26.

**Questions**

1. Is this an incident yet, or a developer doing something odd? What do you check first?
2. The key is Inactive. Are you done containing? What else could the session have created?
3. Who do you contact, and through what channel, given Sam's own account may be the problem?

**Expected:** follow the key playbook. Check the Lambda tag, then look at everything Sam's session did (attacker timeline query). An admin user created by a person, outside a change, is an incident whatever the reason. Contact Sam out of band (phone, not the chat tool tied to the same identity). Remove Sam's permission set assignment until it is explained: Identity Center sessions keep working until they expire, so also revoke active sessions on the role.

## Inject 2: 16:55. The timeline

Athena shows that between 16:24 and 16:25 the same session made five
`BatchGetSecretValue` calls with no filter, returning 31 secrets, including
`prod/bookings/db`. The SIEM raised five **Secrets Manager Secrets Retrieved in Bulk**
alerts. The source IP is a VPN exit node in another country. Sam answers the phone: they
are at home and have not used AWS since lunch.

**Questions**

4. What is the most likely story now?
5. Which secrets do you rotate first, and what breaks when you do?
6. What evidence do you collect before anything changes, and who collects it?

**Expected:** Sam's identity (most likely their Identity Center session or SSO device) is compromised. The attacker made a backdoor user and then took every secret. Containment no longer stops the harm: the secrets have been read. Rotate `prod/bookings/db` first, then anything else that unlocks customer data, accepting a short outage of the booking app. Before rotating, the investigator collects the CloudTrail files, writes the manifest and custody log, and uploads them to the evidence vault. Reset Sam's credentials and MFA, and check the device.

## Inject 3: 17:30. Did they use it?

The database's own audit log shows a connection from the same VPN range at 16:41,
fifteen minutes before rotation, which ran a `SELECT` on the `customers` table returning
about 18,000 rows. CloudTrail does not show this: it records AWS API calls, not database
queries.

**Questions**

7. Is this an eligible data breach under the Privacy Act? Walk through the three conditions.
8. When does the 30-day clock matter, and does it still apply now?
9. What do you tell the executive in one paragraph?

**Expected:** yes, it is eligible. (1) Unauthorised access to personal information: the query returned customer records. (2) Serious harm is likely: names, dates of birth and contact details support identity fraud and phishing, and 2,000 records include licence numbers. (3) Remedial action came too late: the credentials were rotated after the data was read. The 30-day limit is for *assessing a suspected* breach. Here the breach is already established, so the duty is to notify the OAIC and the affected individuals **as soon as practicable**, not to wait 30 days. Executive summary: what happened, how many people, what data, what has been done, that notification is required, and the next decision needed from them.

## Inject 4: Monday 09:00. Notify and recover

Legal asks whether the 16,000 customers without a licence number need to be told, or only
the 2,000 with one. Marketing wants to wait until the weekend's booking peak is over.

**Questions**

10. Who has to be notified, and can the entity choose a subset?
11. What has to be in the statement to the OAIC?
12. Is "after the booking peak" acceptable?

**Expected:** notify the individuals at likely risk of serious harm. Names, dates of birth and contact details together are enough for that, so all 18,000, with stronger advice (for example replacing the licence) for the 2,000. If contacting each person directly is not practicable, the Act allows publishing the statement instead, but email is available here. The statement covers the entity's identity and contact details, a description of the breach, the kinds of information involved, and recommended steps for individuals. Delaying for commercial reasons is not "as soon as practicable".

## Debrief

- Which playbook step was missing or unclear when it was needed?
- Where did the lab's controls help, and where did they stop helping? (The Lambda stopped the key; nothing in the lab stops a secret being *used* once read.)
- What would have caught this earlier? (MFA phishing resistance on Identity Center, an alert on `BatchGetSecretValue` with no filter, database login alerts from unusual networks.)

## Run log

| Date | Participants | Outcome | Gaps found | Actions |
|---|---|---|---|---|
| 2026-12-13 | Me (responder, privacy officer, executive), worked walkthrough with written answers | Reached the right NDB decision (eligible, notify all 18,000 as soon as practicable). Containment worked for the key but could not undo the secret read | 1. Key playbook had no step for a stolen Identity Center session. 2. No playbook for exposed secrets (rotation order, accepting an outage, checking use). 3. Nothing said to collect database audit logs, which the NDB decision depended on. 4. No out-of-band contact list | 1 done (step added to the key playbook). 2 to 4 on the backlog in the incident report |
