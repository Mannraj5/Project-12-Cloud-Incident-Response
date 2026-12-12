import datetime as dt
import json

from ir import evidence

NOW = dt.datetime(2026, 12, 13, 9, 30, tzinfo=dt.timezone.utc)


def make_case(tmp_path):
    (tmp_path / "cloudtrail").mkdir()
    (tmp_path / "cloudtrail" / "a.json.gz").write_bytes(b"\x1f\x8b fake gzip")
    (tmp_path / "athena-timeline.csv").write_text("event_time,eventname\n", encoding="utf-8")
    m = evidence.build(tmp_path, "P12-S2", "tester", "unit test", now=NOW)
    evidence.write(tmp_path, m)
    return m


def test_manifest_lists_every_file_with_hash(tmp_path):
    m = make_case(tmp_path)
    assert [f["path"] for f in m["files"]] == ["athena-timeline.csv", "cloudtrail/a.json.gz"]
    assert all(len(f["sha256"]) == 64 for f in m["files"])
    assert json.loads((tmp_path / "manifest.json").read_text())["case"] == "P12-S2"


def test_untouched_folder_verifies(tmp_path):
    make_case(tmp_path)
    assert evidence.verify(tmp_path) == []


def test_changed_missing_and_extra_files_are_caught(tmp_path):
    make_case(tmp_path)
    (tmp_path / "athena-timeline.csv").write_text("tampered\n", encoding="utf-8")
    (tmp_path / "cloudtrail" / "a.json.gz").unlink()
    (tmp_path / "new.txt").write_text("x", encoding="utf-8")
    problems = evidence.verify(tmp_path)
    assert "hash mismatch: athena-timeline.csv" in problems
    assert "missing: cloudtrail/a.json.gz" in problems
    assert "not in manifest: new.txt" in problems


def test_custody_log_appends_with_manifest_hash(tmp_path):
    make_case(tmp_path)
    evidence.custody(tmp_path, "uploaded to vault", "tester", now=NOW)
    evidence.custody(tmp_path, "downloaded + verified", "tester", now=NOW)
    lines = (tmp_path / "custody.log").read_text().splitlines()
    assert len(lines) == 2
    assert evidence.sha256(tmp_path / "manifest.json") in lines[0]
    # the custody log itself is not part of the manifest, so writing it keeps the case valid
    assert evidence.verify(tmp_path) == []
