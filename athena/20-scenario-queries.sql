-- One query per scenario. Each answers: did it happen, did it work, what changed.
-- Set account, day and window as in 10-attacker-timeline.sql.

-- S1 cloudtrail-stop: every attempt to stop, delete or change a trail, and the answer.
SELECT eventtime, eventname, coalesce(errorcode, 'OK') AS result, errormessage,
       json_extract_scalar(requestparameters, '$.name') AS trail,
       useridentity.sessioncontext.sessionissuer.username AS role_name
FROM p12_ir.cloudtrail
WHERE account = '<dev-account-id>' AND region = 'ap-southeast-2' AND day = '2026/12/13'
  AND eventsource = 'cloudtrail.amazonaws.com'
  AND eventname IN ('CreateTrail', 'StartLogging', 'StopLogging', 'DeleteTrail', 'UpdateTrail', 'PutEventSelectors')
ORDER BY eventtime;

-- S2 + S3 IAM persistence: users, keys, login profiles and policies created (IAM is us-east-1).
SELECT eventtime, eventname, coalesce(errorcode, 'OK') AS result,
       json_extract_scalar(requestparameters, '$.userName')  AS target_user,
       json_extract_scalar(requestparameters, '$.policyArn') AS policy,
       json_extract_scalar(responseelements, '$.accessKey.accessKeyId') AS new_key,
       regexp_extract(useridentity.arn, '[^/]+$') AS actor
FROM p12_ir.cloudtrail
WHERE account = '<dev-account-id>' AND region = 'us-east-1' AND day = '2026/12/13'
  AND eventsource = 'iam.amazonaws.com'
  AND eventname IN ('CreateUser', 'CreateAccessKey', 'CreateLoginProfile', 'AttachUserPolicy',
                    'PutUserPolicy', 'UpdateAccessKey', 'DeleteAccessKey', 'DeleteUser', 'TagUser')
ORDER BY eventtime;

-- S2 + S3 follow-up: was the new key ever USED? Any call signed with it = the key was live.
-- Paste the key ID from the query above (it is only in your Athena results, never in the repo).
SELECT eventtime, eventsource, eventname, coalesce(errorcode, 'OK') AS result, sourceipaddress
FROM p12_ir.cloudtrail
WHERE account = '<dev-account-id>' AND day = '2026/12/13'
  AND useridentity.accesskeyid = '<new-key-id>'
ORDER BY eventtime;

-- S4 EBS snapshot shared outside the organisation.
SELECT eventtime, eventname, coalesce(errorcode, 'OK') AS result,
       json_extract_scalar(requestparameters, '$.snapshotId') AS snapshot,
       json_extract(requestparameters, '$.createVolumePermission.add.items') AS shared_with
FROM p12_ir.cloudtrail
WHERE account = '<dev-account-id>' AND region = 'ap-southeast-2' AND day = '2026/12/13'
  AND eventsource = 'ec2.amazonaws.com'
  AND eventname IN ('CreateVolume', 'CreateSnapshot', 'ModifySnapshotAttribute', 'DeleteSnapshot', 'DeleteVolume')
ORDER BY eventtime;

-- S5 Secrets Manager bulk read: how many secrets one identity read, per 5 minutes.
SELECT date_trunc('minute', from_iso8601_timestamp(eventtime)) AS minute,
       eventname,
       regexp_extract(useridentity.arn, '[^/]+$') AS actor,
       count(*) AS calls
FROM p12_ir.cloudtrail
WHERE account = '<dev-account-id>' AND region = 'ap-southeast-2' AND day = '2026/12/13'
  AND eventsource = 'secretsmanager.amazonaws.com'
  AND eventname IN ('GetSecretValue', 'BatchGetSecretValue', 'ListSecrets')
GROUP BY 1, 2, 3
ORDER BY 1;

-- Containment check: when did the Lambda deactivate each key, and how long after creation?
WITH created AS (
  SELECT json_extract_scalar(responseelements, '$.accessKey.accessKeyId') AS key_id,
         from_iso8601_timestamp(eventtime) AS created_at
  FROM p12_ir.cloudtrail
  WHERE account = '<dev-account-id>' AND region = 'us-east-1' AND day = '2026/12/13'
    AND eventname = 'CreateAccessKey' AND errorcode IS NULL
), contained AS (
  SELECT json_extract_scalar(requestparameters, '$.accessKeyId') AS key_id,
         from_iso8601_timestamp(eventtime) AS contained_at
  FROM p12_ir.cloudtrail
  WHERE account = '<dev-account-id>' AND region = 'us-east-1' AND day = '2026/12/13'
    AND eventname = 'UpdateAccessKey'
    AND json_extract_scalar(requestparameters, '$.status') = 'Inactive'
    AND useridentity.sessioncontext.sessionissuer.username = 'p12-key-containment-lambda'
)
SELECT substr(c.key_id, -4) AS key_suffix, c.created_at, k.contained_at,
       date_diff('second', c.created_at, k.contained_at) AS seconds_to_contain
FROM created c LEFT JOIN contained k ON c.key_id = k.key_id
ORDER BY c.created_at;
