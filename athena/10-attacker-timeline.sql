-- Every API call made by the attacker identity in one window, oldest first.
-- This is the backbone of each incident timeline: who, what, when, from where, and whether
-- it worked. Change the day and the time range for each scenario.

SELECT
  from_iso8601_timestamp(eventtime)                       AS event_time,
  eventsource,
  eventname,
  awsregion,
  coalesce(errorcode, 'OK')                               AS result,
  sourceipaddress,
  useragent,
  useridentity.sessioncontext.sessionissuer.username      AS role_name,
  regexp_extract(useridentity.arn, '[^/]+$')              AS session_name,
  json_extract_scalar(requestparameters, '$.userName')    AS target_user,
  eventid
FROM p12_ir.cloudtrail
WHERE account = '<dev-account-id>'
  AND region IN ('ap-southeast-2', 'us-east-1')
  AND day = '2026/12/13'
  AND useridentity.sessioncontext.sessionissuer.username LIKE 'AWSReservedSSO_p12-RedTeamOperator_%'
  AND from_iso8601_timestamp(eventtime)
      BETWEEN from_iso8601_timestamp('2026-12-13T00:00:00Z')
          AND from_iso8601_timestamp('2026-12-13T23:59:59Z')
ORDER BY event_time;
