"""Deactivate IAM access keys that were created recently by anyone not on the allowlist.

Why polling and not an EventBridge rule on CreateAccessKey: IAM is a global service and
its CloudTrail events are recorded in us-east-1, so an event rule would have to live in
us-east-1. The organisation SCP denies every non-global service outside Sydney, including
EventBridge and Lambda in us-east-1. A schedule in Sydney that calls the (global) IAM API
works inside that guardrail. The cost is a delay of up to one schedule interval.

Settings (environment variables):
  MODE              "dry-run" (log only) or "enforce" (deactivate). Anything else = dry-run.
  LOOKBACK_MINUTES  keys created within this window are checked (default 15).
  ALLOWED_USERS     comma-separated IAM user names that may create keys.
  EXEMPT_TAG        a user with this tag key set to "true" is skipped (default
                    "p12-containment-exempt").

The function never deletes anything. It sets the key to Inactive and tags the user, so a
responder can reactivate the key with one call if it was a false positive.
"""

from __future__ import annotations

import datetime as dt
import json
import os
from typing import Any

CONTAINED_TAG = "p12-contained-at"


def _settings(env: dict[str, str]) -> dict[str, Any]:
    allowed = {u.strip() for u in env.get("ALLOWED_USERS", "").split(",") if u.strip()}
    try:
        lookback = int(env.get("LOOKBACK_MINUTES", "15"))
    except ValueError:
        lookback = 15
    return {
        "enforce": env.get("MODE", "dry-run") == "enforce",
        "lookback": dt.timedelta(minutes=max(lookback, 1)),
        "allowed": allowed,
        "exempt_tag": env.get("EXEMPT_TAG", "p12-containment-exempt"),
    }


def _users(iam):
    for page in iam.get_paginator("list_users").paginate():
        yield from page["Users"]


def _is_exempt(iam, user_name: str, tag_key: str) -> bool:
    tags = iam.list_user_tags(UserName=user_name).get("Tags", [])
    return any(t["Key"] == tag_key and t["Value"].lower() == "true" for t in tags)


def scan(iam, env: dict[str, str], now: dt.datetime | None = None) -> list[dict[str, Any]]:
    """Return one record per recent active key, after acting on it if MODE=enforce."""
    cfg = _settings(env)
    now = now or dt.datetime.now(dt.timezone.utc)
    actions = []
    for user in _users(iam):
        name = user["UserName"]
        keys = iam.list_access_keys(UserName=name)["AccessKeyMetadata"]
        recent = [
            k for k in keys
            if k["Status"] == "Active" and now - k["CreateDate"] <= cfg["lookback"]
        ]
        if not recent:
            continue
        if name in cfg["allowed"] or _is_exempt(iam, name, cfg["exempt_tag"]):
            for k in recent:
                actions.append(_record(name, k, "skipped-allowed", now))
            continue
        for k in recent:
            if cfg["enforce"]:
                iam.update_access_key(UserName=name, AccessKeyId=k["AccessKeyId"], Status="Inactive")
                iam.tag_user(UserName=name, Tags=[{"Key": CONTAINED_TAG, "Value": now.isoformat(timespec="seconds")}])
                actions.append(_record(name, k, "deactivated", now))
            else:
                actions.append(_record(name, k, "would-deactivate", now))
    return actions


def _record(user: str, key: dict[str, Any], action: str, now: dt.datetime) -> dict[str, Any]:
    age = (now - key["CreateDate"]).total_seconds()
    return {
        "user": user,
        # Only the last 4 characters: enough to match the key in CloudTrail, not enough to use it.
        "access_key_suffix": key["AccessKeyId"][-4:],
        "created": key["CreateDate"].isoformat(timespec="seconds"),
        "age_seconds": int(age),
        "action": action,
    }


def lambda_handler(event, context):  # pragma: no cover - thin AWS wrapper
    import boto3

    actions = scan(boto3.client("iam"), dict(os.environ))
    for a in actions:
        print(json.dumps({"p12_containment": a}))
    return {"checked_at": dt.datetime.now(dt.timezone.utc).isoformat(), "actions": actions}
