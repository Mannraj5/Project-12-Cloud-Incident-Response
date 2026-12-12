"""Tests for the key containment Lambda, with a small fake IAM client (no AWS calls)."""

import datetime as dt
import importlib.util
from pathlib import Path

HANDLER = Path(__file__).resolve().parent.parent / "modules" / "key-containment" / "lambda" / "handler.py"
spec = importlib.util.spec_from_file_location("handler", HANDLER)
handler = importlib.util.module_from_spec(spec)
spec.loader.exec_module(handler)

NOW = dt.datetime(2026, 12, 12, 10, 0, tzinfo=dt.timezone.utc)


class FakeIAM:
    def __init__(self, users):
        # users: {name: {"keys": [(id, status, minutes_ago)], "tags": {k: v}}}
        self.users = users
        self.calls = []

    def get_paginator(self, op):
        assert op == "list_users"
        names = list(self.users)

        class P:
            def paginate(_self):
                # two pages, to prove pagination is followed
                half = len(names) // 2
                yield {"Users": [{"UserName": n} for n in names[:half]]}
                yield {"Users": [{"UserName": n} for n in names[half:]]}

        return P()

    def list_access_keys(self, UserName):
        return {"AccessKeyMetadata": [
            {"AccessKeyId": kid, "Status": st, "CreateDate": NOW - dt.timedelta(minutes=ago)}
            for kid, st, ago in self.users[UserName]["keys"]
        ]}

    def list_user_tags(self, UserName):
        return {"Tags": [{"Key": k, "Value": v} for k, v in self.users[UserName].get("tags", {}).items()]}

    def update_access_key(self, **kw):
        self.calls.append(("update_access_key", kw))

    def tag_user(self, **kw):
        self.calls.append(("tag_user", kw))


def users():
    return {
        "stratus-red-team-admin": {"keys": [("TESTKEYTESTKEY000001", "Active", 2)]},
        "old-user": {"keys": [("TESTKEYTESTKEY000002", "Active", 600)]},
        "inactive": {"keys": [("TESTKEYTESTKEY000003", "Inactive", 1)]},
        "ci-deployer": {"keys": [("TESTKEYTESTKEY000004", "Active", 3)]},
        "tagged": {"keys": [("TESTKEYTESTKEY000005", "Active", 3)], "tags": {"p12-containment-exempt": "true"}},
        "no-keys": {"keys": []},
    }


def test_dry_run_is_the_default_and_changes_nothing():
    iam = FakeIAM(users())
    actions = handler.scan(iam, {"ALLOWED_USERS": "ci-deployer"}, now=NOW)
    assert iam.calls == []
    by_user = {a["user"]: a["action"] for a in actions}
    assert by_user == {
        "stratus-red-team-admin": "would-deactivate",
        "ci-deployer": "skipped-allowed",
        "tagged": "skipped-allowed",
    }


def test_enforce_deactivates_and_tags_only_recent_unallowed_keys():
    iam = FakeIAM(users())
    actions = handler.scan(iam, {"MODE": "enforce", "ALLOWED_USERS": "ci-deployer"}, now=NOW)
    updates = [kw for op, kw in iam.calls if op == "update_access_key"]
    assert updates == [{"UserName": "stratus-red-team-admin", "AccessKeyId": "TESTKEYTESTKEY000001", "Status": "Inactive"}]
    tags = [kw for op, kw in iam.calls if op == "tag_user"]
    assert tags[0]["UserName"] == "stratus-red-team-admin"
    assert tags[0]["Tags"][0]["Key"] == handler.CONTAINED_TAG
    assert [a["action"] for a in actions if a["user"] == "stratus-red-team-admin"] == ["deactivated"]


def test_records_never_hold_the_full_key_id():
    actions = handler.scan(FakeIAM(users()), {}, now=NOW)
    for a in actions:
        assert len(a["access_key_suffix"]) == 4
        assert "TESTKEYTESTKEY" not in str(a)


def test_unknown_mode_falls_back_to_dry_run():
    iam = FakeIAM(users())
    handler.scan(iam, {"MODE": "Enforce"}, now=NOW)  # wrong case
    assert iam.calls == []


def test_lookback_window_is_respected():
    iam = FakeIAM({"u": {"keys": [("TESTKEYTESTKEY000009", "Active", 20)]}})
    assert handler.scan(iam, {"LOOKBACK_MINUTES": "15"}, now=NOW) == []
    assert len(handler.scan(iam, {"LOOKBACK_MINUTES": "30"}, now=NOW)) == 1
    assert len(handler.scan(iam, {"LOOKBACK_MINUTES": "not-a-number"}, now=NOW)) == 0  # falls back to 15
