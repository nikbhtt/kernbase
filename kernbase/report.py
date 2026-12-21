"""Fleet results as Markdown, JSON and CSV, plus run-to-run drift."""
from __future__ import annotations

import csv
import io
import json
from collections import Counter

from .checks import SEV_ORDER, grade, score


def build(results: dict, roles: dict, today: str) -> dict:
    hosts = []
    for name, findings in results.items():
        pts = score(findings)
        hosts.append({
            "host": name,
            "role": roles.get(name, ""),
            "score": pts,
            "grade": grade(pts),
            "fail": sum(f.status == "fail" for f in findings),
            "waived": sum(f.status == "waived" for f in findings),
            "unknown": sum(f.status == "unknown" for f in findings),
            "findings": [f.__dict__ for f in sorted(findings, key=lambda f: (-SEV_ORDER[f.severity], f.check))],
        })
    by_check = Counter()
    for h in hosts:
        for f in h["findings"]:
            if f["status"] == "fail":
                by_check[(f["check"], f["title"])] += 1
    return {
        "date": today,
        "hosts": hosts,
        "fleet": {
            "hosts": len(hosts),
            "average_score": round(sum(h["score"] for h in hosts) / len(hosts), 1) if hosts else 0,
            "most_common": [{"check": c, "title": t, "hosts": n} for (c, t), n in by_check.most_common()],
        },
    }


def to_json(rep: dict) -> str:
    return json.dumps(rep, indent=2) + "\n"


def to_csv(rep: dict) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["host", "role", "check", "severity", "status", "subject", "title", "detail", "fix", "note"])
    for h in rep["hosts"]:
        for f in h["findings"]:
            w.writerow([h["host"], h["role"], f["check"], f["severity"], f["status"], f["subject"], f["title"], f["detail"], f["fix"], f["note"]])
    return buf.getvalue()


def to_md(rep: dict) -> str:
    L = [f"# Kernel and mount baseline, {rep['date']}", "",
         f"{rep['fleet']['hosts']} hosts, average score {rep['fleet']['average_score']}.", "",
         "| Host | Role | Score | Grade | Failing | Waived | Unknown |", "|---|---|---|---|---|---|---|"]
    for h in sorted(rep["hosts"], key=lambda h: h["score"]):
        L.append(f"| {h['host']} | {h['role'] or '-'} | {h['score']} | {h['grade']} | {h['fail']} | {h['waived']} | {h['unknown']} |")
    if rep["fleet"]["most_common"]:
        L += ["", "## Most common gaps", ""]
        for c in rep["fleet"]["most_common"][:10]:
            L.append(f"- {c['check']} {c['title']}: {c['hosts']} host(s)")
    for h in sorted(rep["hosts"], key=lambda h: h["score"]):
        L += ["", f"## {h['host']} ({h['grade']}, {h['score']})", ""]
        if not h["findings"]:
            L.append("No findings.")
        for f in h["findings"]:
            tag = f["severity"].upper() if f["status"] == "fail" else f["status"].upper()
            L.append(f"- **{tag} {f['check']} {f['title']}**: {f['detail']}")
            if f["note"]:
                L.append(f"  - Note: {f['note']}")
            if f["status"] == "fail":
                L.append(f"  - Fix: {f['fix']}")
    return "\n".join(L) + "\n"


def drift(old: dict, new: dict) -> dict:
    def keyed(rep):
        return {(h["host"], f["check"], f["subject"]): f for h in rep["hosts"] for f in h["findings"] if f["status"] == "fail"}

    a, b = keyed(old), keyed(new)
    olds = {h["host"]: h["score"] for h in old["hosts"]}
    hosts = []
    for h in new["hosts"]:
        if h["host"] in olds and olds[h["host"]] != h["score"]:
            hosts.append({"host": h["host"], "before": olds[h["host"]], "after": h["score"]})
    return {
        "new": [dict(b[k], host=k[0]) for k in sorted(set(b) - set(a))],
        "resolved": [dict(a[k], host=k[0]) for k in sorted(set(a) - set(b))],
        "score_changes": hosts,
        "hosts_added": sorted({h["host"] for h in new["hosts"]} - set(olds)),
        "hosts_gone": sorted(set(olds) - {h["host"] for h in new["hosts"]}),
    }


def drift_md(d: dict) -> str:
    L = ["# Baseline drift", ""]
    L.append(f"{len(d['new'])} new finding(s), {len(d['resolved'])} resolved.")
    for title, items in (("New", d["new"]), ("Resolved", d["resolved"])):
        if items:
            L += ["", f"## {title}", ""]
            L += [f"- {f['host']} {f['check']} {f['title']} ({f['subject']})" for f in items]
    if d["score_changes"]:
        L += ["", "## Score changes", ""]
        L += [f"- {c['host']}: {c['before']} -> {c['after']}" for c in d["score_changes"]]
    for k in ("hosts_added", "hosts_gone"):
        if d[k]:
            L += ["", f"{k.replace('_', ' ').capitalize()}: {', '.join(d[k])}"]
    return "\n".join(L) + "\n"
