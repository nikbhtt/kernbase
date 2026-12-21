"""Command line: `kernbase scan DIR` and `kernbase diff OLD.json NEW.json`."""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys

from . import report
from .checks import SEV_ORDER, apply_policy, evaluate
from .load import LoadError, load_fleet


def _write(path, text):
    if path:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)


def scan(a) -> int:
    try:
        hosts = load_fleet(a.directory)
        policy = {}
        if a.policy:
            with open(a.policy, encoding="utf-8") as fh:
                policy = json.load(fh)
        today = dt.date.fromisoformat(a.today) if a.today else dt.date.today()
    except (LoadError, OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    roles = policy.get("roles", {})
    results = {h.name: apply_policy(evaluate(h, roles.get(h.name, "")), policy, today) for h in hosts}
    rep = report.build(results, roles, today.isoformat())
    _write(a.md, report.to_md(rep))
    _write(a.json, report.to_json(rep))
    _write(a.csv, report.to_csv(rep))
    for h in sorted(rep["hosts"], key=lambda h: h["score"]):
        print(f"{h['host']:<16} {h['grade']}  {h['score']:>3}  fail={h['fail']} waived={h['waived']} unknown={h['unknown']}")
    if a.fail_on != "none":
        floor = SEV_ORDER[a.fail_on]
        if any(f["status"] == "fail" and SEV_ORDER[f["severity"]] >= floor for h in rep["hosts"] for f in h["findings"]):
            return 1
    return 0


def diff(a) -> int:
    try:
        with open(a.old, encoding="utf-8") as fh:
            old = json.load(fh)
        with open(a.new, encoding="utf-8") as fh:
            new = json.load(fh)
    except (OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    d = report.drift(old, new)
    text = report.drift_md(d)
    _write(a.md, text)
    print(text, end="")
    return 1 if (a.fail_on_new and d["new"]) else 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="kernbase", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="check exported hosts against the baseline")
    s.add_argument("directory")
    s.add_argument("--policy", help="JSON with host roles and waivers")
    s.add_argument("--md"), s.add_argument("--json"), s.add_argument("--csv")
    s.add_argument("--fail-on", choices=["high", "medium", "low", "none"], default="high")
    s.add_argument("--today", help="date for waiver expiry (YYYY-MM-DD), default today")
    s.set_defaults(fn=scan)
    d = sub.add_parser("diff", help="compare two JSON reports")
    d.add_argument("old"), d.add_argument("new")
    d.add_argument("--md")
    d.add_argument("--fail-on-new", action="store_true")
    d.set_defaults(fn=diff)
    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
