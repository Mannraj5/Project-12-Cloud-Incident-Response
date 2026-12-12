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
    data["teardown"] = {k: True for k in data["teardown"]}
    data["teardown"]["cost_usd"] = 0.12
    return data


def test_committed_register_is_valid():
    assert scenarios.validate(real()) == []


def test_committed_results_table_is_current():
    assert (ROOT / "docs" / "detection-results.md").read_text(encoding="utf-8") == scenarios.render(real())


def test_finished_register_meets_definition_of_done():
    assert scenarios.done_problems(finished()) == []


def test_fresh_register_is_not_done():
    problems = scenarios.done_problems(real())
    assert any("not run yet" in p for p in problems)
    assert any("cost_usd" in p for p in problems)


def test_gap_needs_a_new_rule():
    data = finished()
    data["scenarios"][3]["detection"] = "gap"
    data["scenarios"][3]["detections"] = []
    assert any("new_rule" in e for e in scenarios.validate(data))
    data["scenarios"][3]["new_rule"] = "p9:aws_ebs_snapshot_shared_externally"
    assert scenarios.validate(data) == []


def test_times_must_make_sense():
    data = finished()
    data["scenarios"][0]["detections"][0]["alert_at"] = "2026-12-13T09:00:00Z"  # before detonation
    data["scenarios"][1]["detonated_at"] = "2026-12-13T12:00:00Z"  # outside window
    data["scenarios"][1]["detections"][0]["alert_at"] = "2026-12-13T12:05:00Z"
    errors = scenarios.validate(data)
    assert any("S1" in e and "before the detonation" in e for e in errors)
    assert any("S2" in e and "outside the window" in e for e in errors)


def test_minutes_to_alert_in_table():
    table = scenarios.render(finished())
    assert "| 12.5 |" in table
    assert "**5 of 5 detected, 0 gaps turned into new rules.**" in table


def test_bad_ids_are_rejected():
    data = finished()
    data["scenarios"][0]["technique"] = "cloudtrail-stop"
    data["scenarios"][0]["attack"] = "T15"
    errors = scenarios.validate(data)
    assert len([e for e in errors if e.startswith("S1")]) == 2
