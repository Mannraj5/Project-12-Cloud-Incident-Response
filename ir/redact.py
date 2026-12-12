"""Find identifiers that must not be published: AWS account IDs, ARNs with an account,
email addresses, IPv4 addresses and access key IDs.

Placeholders used in examples and tests (111111111111, 222222222222, 333333333333,
123456789012, 000000000000) are allowed.
"""

from __future__ import annotations

import re
from pathlib import Path

ALLOWED_ACCOUNTS = {"111111111111", "222222222222", "333333333333", "123456789012", "000000000000"}
ALLOWED_EMAIL_DOMAINS = {"example.com", "example.org", "noreply.github.com"}

PATTERNS = {
    "account_id": re.compile(r"(?<!\d)(?<!\d\.)\d{12}(?!\d)(?!\.\d)"),  # a full stop after it is still a match
    "email": re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+\.)+[A-Za-z]{2,}"),
    "ipv4": re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])"),
    "access_key": re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b"),
}
ALLOWED_IPS = {"0.0.0.0", "127.0.0.1"}

TEXT_SUFFIXES = {".md", ".yml", ".yaml", ".json", ".csv", ".tf", ".hcl", ".py", ".txt", ".example", ".toml", ".sql"}
SKIP_DIRS = {".git", ".venv", ".terraform", "__pycache__", ".pytest_cache", "raw"}
SKIP_TOP = {"stratus-output", "logs", "cases"}  # local-only folders, gitignored
LOCAL_SUFFIX = ".local.sql"  # Athena SQL with real values, gitignored


def find_leaks(text: str) -> list[tuple[str, str]]:
    leaks = []
    for kind, pattern in PATTERNS.items():
        for match in pattern.finditer(text):
            value = match.group(0)
            if kind == "account_id" and value in ALLOWED_ACCOUNTS:
                continue
            if kind == "email" and value.split("@", 1)[1].lower() in ALLOWED_EMAIL_DOMAINS:
                continue
            if kind == "ipv4" and (value in ALLOWED_IPS or not _is_ip(value)):
                continue
            leaks.append((kind, value))
    return leaks


def _is_ip(value: str) -> bool:
    return all(0 <= int(p) <= 255 for p in value.split("."))


def scrub(text: str) -> str:
    """Replace identifiers with placeholders (used on anything copied out of a raw scan)."""
    text = PATTERNS["access_key"].sub("AKIA****************", text)
    text = PATTERNS["email"].sub("user@example.com", text)
    text = PATTERNS["account_id"].sub(
        lambda m: m.group(0) if m.group(0) in ALLOWED_ACCOUNTS else "<account-id>", text
    )
    text = PATTERNS["ipv4"].sub(
        lambda m: m.group(0) if m.group(0) in ALLOWED_IPS or not _is_ip(m.group(0)) else "<ip>", text
    )
    return text


def scan_tree(root: Path) -> list[tuple[Path, str, str]]:
    found = []
    for path in root.rglob("*"):
        parts = path.relative_to(root).parts
        if not path.is_file() or any(p in SKIP_DIRS for p in parts) or parts[0] in SKIP_TOP or path.name.endswith(LOCAL_SUFFIX):
            continue
        if path.suffix.lower() not in TEXT_SUFFIXES and path.name not in {".gitignore"}:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for kind, value in find_leaks(text):
            found.append((path.relative_to(root), kind, value))
    return found
