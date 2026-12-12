import copy
from pathlib import Path

from ir import scenarios

ROOT = Path(__file__).resolve().parent.parent


def real():
    return scenarios.load(ROOT / "registers" / "scenarios.yml")


def finished():
    data = copy.deepcopy(real())
    for s in data["scenarios"]:
        s["window"] = "2026-12-13T09:00:00Z/2026-12-13T11:00:00Z"
        s["detonated_at"] = "2026-12-13T09:10:00Z"
        s["outcome"] = "succeeded"
        s["detections"] = [{"by": "p9:rule", "alert_at": "2026-12-13T09:22:30Z"}]
        s["detection"] = "detected"
        s["cleanup_verified"] = True
        s["contained_at"] = None
    data["teardown"] = {k: True for k in data["teardown"]}
    data["teardown"]["cost_usd"] = 0.12
    return data


def by_id(data, sid):
    return next(s for s in data["scenarios"] if s["id"] == sid)


def test_committed_register_is_valid():
    assert scenarios.validate(real()) == []


def test_committed_results_table_is_current():
    assert (ROOT / "docs" / "detection-results.md").read_text(encoding="utf-8") == scenarios.render(real())


def test_finished_register_meets_definition_of_done():
    assert scenarios.done_problems(finished()) == []


def test_fresh_register_is_not_done():
    data = copy.deepcopy(real())
    by_id(data, "S5")["outcome"] = "pending"  # every scenario has run by now; fake a fresh one
    data["teardown"]["cost_usd"] = None
    problems = scenarios.done_problems(data)
    assert any("not run yet" in p for p in problems)
    assert any("cost_usd" in p for p in problems)


def test_gap_needs_a_new_rule():
    data = finished()
    by_id(data, "S4")["detection"] = "gap"
    by_id(data, "S4")["detections"] = []
    by_id(data, "S4")["new_rule"] = None
    assert any("new_rule" in e for e in scenarios.validate(data))
    by_id(data, "S4")["new_rule"] = "p9:aws_ebs_snapshot_shared_externally"
    assert scenarios.validate(data) == []


def test_times_must_make_sense():
    data = finished()
    by_id(data, "S1")["detections"][0]["alert_at"] = "2026-12-13T09:00:00Z"  # before detonation
    by_id(data, "S2")["detonated_at"] = "2026-12-13T12:00:00Z"  # outside window
    by_id(data, "S2")["detections"][0]["alert_at"] = "2026-12-13T12:05:00Z"
    errors = scenarios.validate(data)
    assert any("S1" in e and "before the detonation" in e for e in errors)
    assert any("S2" in e and "outside the window" in e for e in errors)


def test_minutes_to_alert_in_table():
    table = scenarios.render(finished())
    assert "| 12.5 |" in table
    data = finished()
    n = len(data["scenarios"])
    k = sum(1 for s in data["scenarios"] if s.get("new_rule"))
    assert f"**{n} of {n} detected, {k} gap{"" if k == 1 else "s"} turned into new rules.**" in table


def test_partial_gap_counts_as_new_rule():
    data = finished()
    for s in data["scenarios"]:
        s["new_rule"] = None
    by_id(data, "S2")["new_rule"] = "p9:aws_iam_user_created_or_admin_attached"
    assert "1 gap turned into new rules" in scenarios.render(data)


def test_bad_ids_are_rejected():
    data = finished()
    by_id(data, "S1")["technique"] = "cloudtrail-stop"
    by_id(data, "S1")["attack"] = "T15"
    errors = scenarios.validate(data)
    assert len([e for e in errors if e.startswith("S1")]) == 2
