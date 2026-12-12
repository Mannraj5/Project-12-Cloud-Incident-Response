"""Validate registers/scenarios.yml, render the detection results table, check done."""

from __future__ import annotations

import datetime as dt
import re
from pathlib import Path
from typing import Any

import yaml

OUTCOMES = {"pending", "succeeded", "blocked"}
DETECTIONS = {"pending", "detected", "gap"}
TECHNIQUE = re.compile(r"^aws\.[a-z-]+\.[a-z0-9-]+$")
ATTACK = re.compile(r"^T\d{4}(\.\d{3})?$")
WINDOW = re.compile(r"^(\S+)/(\S+)$")


def load(path: Path) -> dict[str, Any]:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _time(value: Any) -> dt.datetime | None:
    if value in (None, ""):
        return None
    if isinstance(value, dt.datetime):
        return value if value.tzinfo else value.replace(tzinfo=dt.timezone.utc)
    text = str(value).replace("Z", "+00:00")
    parsed = dt.datetime.fromisoformat(text)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=dt.timezone.utc)


def validate(data: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    seen = set()
    for s in data.get("scenarios", []):
        sid = s.get("id", "?")
        if sid in seen:
            errors.append(f"{sid}: duplicate id")
        seen.add(sid)
        if not TECHNIQUE.match(str(s.get("technique", ""))):
            errors.append(f"{sid}: technique must look like aws.<tactic>.<name>")
        if not ATTACK.match(str(s.get("attack", ""))):
            errors.append(f"{sid}: attack must be an ATT&CK ID like T1098.001")
        if s.get("outcome") not in OUTCOMES:
            errors.append(f"{sid}: outcome must be one of {sorted(OUTCOMES)}")
        if s.get("detection") not in DETECTIONS:
            errors.append(f"{sid}: detection must be one of {sorted(DETECTIONS)}")
        try:
            det = _time(s.get("detonated_at"))
            contained = _time(s.get("contained_at"))
            if s.get("window"):
                m = WINDOW.match(str(s["window"]))
                if not m:
                    errors.append(f"{sid}: window must be start/end")
                else:
                    start, end = _time(m.group(1)), _time(m.group(2))
                    if end <= start:
                        errors.append(f"{sid}: window ends before it starts")
                    if det and not (start <= det <= end):
                        errors.append(f"{sid}: detonated_at is outside the window")
            for d in s.get("detections") or []:
                if not d.get("by"):
                    errors.append(f"{sid}: every detection needs 'by'")
                at = _time(d.get("alert_at"))
                if at and det and at < det:
                    errors.append(f"{sid}: alert from {d.get('by')} is before the detonation")
            if contained and det and contained < det:
                errors.append(f"{sid}: contained_at is before the detonation")
        except ValueError as exc:
            errors.append(f"{sid}: bad time ({exc})")
        if s.get("detection") == "detected" and not s.get("detections"):
            errors.append(f"{sid}: detection is 'detected' but no detections are listed")
        if s.get("detection") == "gap" and not s.get("new_rule"):
            errors.append(f"{sid}: a gap needs new_rule (the rule written to close it)")
        if s.get("outcome") != "pending" and not s.get("detonated_at"):
            errors.append(f"{sid}: outcome set but detonated_at missing")
    return errors


def minutes_between(start: Any, end: Any) -> float | None:
    a, b = _time(start), _time(end)
    if not a or not b:
        return None
    return round((b - a).total_seconds() / 60, 1)


def first_alert(s: dict[str, Any]) -> tuple[str | None, float | None]:
    best: tuple[str | None, float | None] = (None, None)
    for d in s.get("detections") or []:
        mins = minutes_between(s.get("detonated_at"), d.get("alert_at"))
        if mins is not None and (best[1] is None or mins < best[1]):
            best = (d["by"], mins)
    return best


def render(data: dict[str, Any]) -> str:
    lines = [
        "# Detection results",
        "",
        "Generated from `registers/scenarios.yml` by `python -m ir results`. Do not edit by hand.",
        "",
        "| # | Technique | ATT&CK | Attack result | Detected by | Minutes to first alert | Minutes to contain | Gap → new rule |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for s in data.get("scenarios", []):
        by = ", ".join(f"`{d['by']}`" for d in s.get("detections") or []) or "—"
        _, mins = first_alert(s)
        contain = minutes_between(s.get("detonated_at"), s.get("contained_at"))
        lines.append(
            f"| {s['id']} | `{s['technique']}` | {s['attack']} | {s['outcome']} | "
            f"{by if s['detection'] != 'gap' else 'gap: ' + by} | {'—' if mins is None else mins} | "
            f"{'—' if contain is None else contain} | {s.get('new_rule') or '—'} |"
        )
    total = len(data.get("scenarios", []))
    detected = sum(1 for s in data["scenarios"] if s["detection"] == "detected")
    # Counts full gaps and partial ones (detected, but part of the attack raised nothing).
    new_rules = sum(1 for s in data["scenarios"] if s.get("new_rule"))
    lines += ["", f"**{detected} of {total} detected, {new_rules} gap{'' if new_rules == 1 else 's'} turned into new rules.**", ""]
    return "\n".join(lines)


def done_problems(data: dict[str, Any]) -> list[str]:
    """Definition of done from the roadmap: every technique detected or the gap closed by a
    new rule, cleanup verified, cost recorded, and the lab switched off."""
    problems = validate(data)
    for s in data.get("scenarios", []):
        if s["outcome"] == "pending":
            problems.append(f"{s['id']}: not run yet")
        if s["detection"] == "pending":
            problems.append(f"{s['id']}: detection result not recorded")
        if not s.get("cleanup_verified"):
            problems.append(f"{s['id']}: cleanup not verified")
    td = data.get("teardown", {})
    for key in ("red_team_assignment_removed", "guardduty_disabled", "containment_disabled", "stratus_cleanup_all"):
        if not td.get(key):
            problems.append(f"teardown: {key} is not true")
    if td.get("cost_usd") is None:
        problems.append("teardown: cost_usd not recorded")
    return problems
