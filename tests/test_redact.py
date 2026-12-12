from pathlib import Path

from ir.redact import find_leaks, scan_tree, scrub

# Built from pieces so this file does not trip the repo-wide lint test below.
ACCT = "4444" + "55556666"
EMAIL = "alex" + "@" + "contoso.com"
IP = "203.0" + ".113.9"


def test_real_looking_ids_are_found():
    text = f"arn:aws:iam::{ACCT}:role/x owner {EMAIL} from {IP} key AKIA" + "ABCDEFGHIJKLMNOP"
    kinds = {k for k, _ in find_leaks(text)}
    assert kinds == {"account_id", "email", "ipv4", "access_key"}


def test_placeholders_and_versions_are_allowed():
    text = "111111111111 222222222222 user@example.com 127.0.0.1 prowler 5.54.0 terraform 1.17.2 2026-12-11"
    assert find_leaks(text) == []


def test_longer_numbers_are_not_account_ids():
    assert find_leaks("run 46394926112 id 1476351326 and 1234567890123") == []


def test_scrub_replaces_everything_it_finds():
    text = f"account {ACCT} user {EMAIL} ip {IP}"
    assert find_leaks(scrub(text)) == []
    assert "<account-id>" in scrub(text)


def test_scan_tree_skips_raw_scan_output(tmp_path: Path):
    (tmp_path / "scans" / "raw").mkdir(parents=True)
    (tmp_path / "scans" / "raw" / "x.csv").write_text(ACCT, encoding="utf-8")
    (tmp_path / "ok.md").write_text("nothing here", encoding="utf-8")
    assert scan_tree(tmp_path) == []
    (tmp_path / "leak.md").write_text(ACCT, encoding="utf-8")
    assert [str(p) for p, _, _ in scan_tree(tmp_path)] == ["leak.md"]


def test_repository_itself_is_clean():
    root = Path(__file__).resolve().parent.parent
    assert scan_tree(root) == []


def test_account_id_at_end_of_sentence():
    # Prowler writes "... configured for the account <id>." (found in the first real scan)
    assert [k for k, _ in find_leaks(f"not configured for the account {ACCT}.")] == ["account_id"]
    assert ACCT not in scrub(f"for the account {ACCT}.")


def test_scan_tree_skips_local_only_files(tmp_path: Path):
    (tmp_path / "cases" / "S2").mkdir(parents=True)
    (tmp_path / "cases" / "S2" / "timeline.csv").write_text(ACCT, encoding="utf-8")
    (tmp_path / "athena").mkdir()
    (tmp_path / "athena" / "00-create-table.local.sql").write_text(ACCT, encoding="utf-8")
    assert scan_tree(tmp_path) == []
