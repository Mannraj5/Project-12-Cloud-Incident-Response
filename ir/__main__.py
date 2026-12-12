"""python -m ir <command>

  results   validate registers/scenarios.yml and write docs/detection-results.md
  done      check the definition of done (all run, detected or gap closed, teardown, cost)
  manifest  hash every file in an evidence folder -> manifest.json + custody.log line
  verify    re-check an evidence folder against its manifest.json
  custody   add a chain of custody line (e.g. after upload or download)
  lint      fail if any tracked text file holds an account ID, email, IP or key
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import evidence, scenarios
from .redact import scan_tree

ROOT = Path(__file__).resolve().parent.parent
REGISTER = ROOT / "registers" / "scenarios.yml"
RESULTS_MD = ROOT / "docs" / "detection-results.md"


def cmd_results(args) -> int:
    data = scenarios.load(REGISTER)
    errors = scenarios.validate(data)
    for e in errors:
        print(f"error: {e}", file=sys.stderr)
    if errors:
        return 1
    RESULTS_MD.write_text(scenarios.render(data), encoding="utf-8")
    print(f"wrote {RESULTS_MD.relative_to(ROOT)}")
    return 0


def cmd_done(args) -> int:
    problems = scenarios.done_problems(scenarios.load(REGISTER))
    for p in problems:
        print(f"not done: {p}")
    if not problems:
        print("definition of done: met")
    return 1 if problems else 0


def cmd_manifest(args) -> int:
    folder = Path(args.folder)
    m = evidence.build(folder, args.case, args.collector, args.source)
    evidence.write(folder, m)
    print(evidence.custody(folder, "collected + hashed", args.collector, f"{len(m['files'])} files from {args.source}"))
    return 0


def cmd_verify(args) -> int:
    problems = evidence.verify(Path(args.folder))
    for p in problems:
        print(p)
    print("evidence intact" if not problems else f"{len(problems)} problem(s)")
    return 1 if problems else 0


def cmd_custody(args) -> int:
    print(evidence.custody(Path(args.folder), args.action, args.who, args.note))
    return 0


def cmd_lint(args) -> int:
    found = scan_tree(ROOT)
    for path, kind, value in found:
        shown = value if kind == "ipv4" else value[:4] + "…"
        print(f"{path}: {kind} {shown}")
    print("lint: clean" if not found else f"lint: {len(found)} identifier(s) found")
    return 1 if found else 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="python -m ir", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("results").set_defaults(func=cmd_results)
    sub.add_parser("done").set_defaults(func=cmd_done)
    sub.add_parser("lint").set_defaults(func=cmd_lint)

    m = sub.add_parser("manifest")
    m.add_argument("folder")
    m.add_argument("--case", required=True, help="e.g. P12-S2")
    m.add_argument("--collector", required=True, help="who collected it, e.g. p12-IR-Investigator")
    m.add_argument("--source", required=True, help="e.g. org trail bucket, Dev prefix, 2026-12-13")
    m.set_defaults(func=cmd_manifest)

    v = sub.add_parser("verify")
    v.add_argument("folder")
    v.set_defaults(func=cmd_verify)

    c = sub.add_parser("custody")
    c.add_argument("folder")
    c.add_argument("--action", required=True)
    c.add_argument("--who", required=True)
    c.add_argument("--note", default="")
    c.set_defaults(func=cmd_custody)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
