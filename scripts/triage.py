"""Turn scanner output into a remediation register.

Reads bandit, pip-audit and checkov JSON from a "before" scan and an
"after" scan, gives every finding a severity and a due date, marks it fixed
or open, and links the commit that fixed it (found with `git log --grep`).

    python scripts/triage.py docs/scans/before docs/scans/after --found 2026-12-14 > docs/register.md
"""

from __future__ import annotations

import argparse
import json
import subprocess  # nosec B404 - fixed git arguments, no shell
from dataclasses import dataclass
from datetime import date, timedelta
from pathlib import Path

SLA_DAYS = {"Critical": 7, "High": 30, "Medium": 90, "Low": 180}

# checkov has no severities offline; these are ours, by what the misconfiguration exposes
CHECKOV_SEVERITY = {
    "CKV_AWS_20": "Critical",  # bucket readable by everyone
    "CKV2_AWS_6": "High",  # no public access block
    **{c: "High" for c in ("CKV_AWS_62", "CKV_AWS_63", "CKV_AWS_286", "CKV_AWS_287", "CKV_AWS_288",
                           "CKV_AWS_289", "CKV_AWS_290", "CKV_AWS_355", "CKV2_AWS_40")},  # IAM wildcards
    "CKV_AWS_145": "Medium", "CKV_AWS_19": "Medium", "CKV2_AWS_61": "Low", "CKV_AWS_21": "Medium",
    "CKV_AWS_18": "Low", "CKV_AWS_144": "Low", "CKV2_AWS_62": "Low",
}


@dataclass
class Finding:
    key: str  # stable id used to match before/after
    tool: str
    rule: str
    severity: str
    where: str
    title: str


def load(folder: Path) -> list[Finding]:
    out: list[Finding] = []
    b = json.loads((folder / "bandit.json").read_text())
    for r in b["results"]:
        sev = r["issue_severity"].title()
        out.append(Finding(f"bandit:{r['test_id']}:{r['code'].strip()[:40]}", "bandit", r["test_id"], sev,
                           f"{r['filename']}:{r['line_number']}", r["issue_text"]))
    p = json.loads((folder / "pip-audit.json").read_text())
    for d in p["dependencies"]:
        if d.get("vulns"):
            ids = sorted({v["id"] for v in d["vulns"]})
            fix = max((fv for v in d["vulns"] for fv in v.get("fix_versions", [])), default="?",
                      key=lambda s: tuple(int(x) if x.isdigit() else 0 for x in s.split(".")))
            # no CVSS offline: a known-vulnerable runtime dependency is High until triaged
            out.append(Finding(f"pip-audit:{d['name']}", "pip-audit", d["name"], "High",
                               f"requirements.txt ({d['name']}=={d['version']})",
                               f"{len(ids)} advisories, fixed by {fix}"))
    c = json.loads((folder / "checkov.json").read_text())
    c = c[0] if isinstance(c, list) else c
    for f in c.get("results", {}).get("failed_checks", []):
        out.append(Finding(f"checkov:{f['check_id']}:{f['resource']}", "checkov", f["check_id"],
                           CHECKOV_SEVERITY.get(f["check_id"], "Medium"),
                           f"{f['file_path'].lstrip('/')} ({f['resource']})", f["check_name"]))
    return out


def fix_commit(f: Finding) -> str:
    grep = f.rule if f.tool == "bandit" else f.tool
    r = subprocess.run(["git", "log", "--format=%h %s", f"--grep={grep}", "--reverse"],  # nosec B603 B607
                       capture_output=True, text=True, check=False)
    first = r.stdout.splitlines()[:1]
    return first[0] if first else ""


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("before", type=Path)
    ap.add_argument("after", type=Path)
    ap.add_argument("--found", type=date.fromisoformat, default=date.today())
    a = ap.parse_args()

    before, after = load(a.before), load(a.after)
    still_open = {f.key for f in after}
    order = list(SLA_DAYS)
    before.sort(key=lambda f: (order.index(f.severity), f.tool, f.rule))

    counts = {s: sum(f.severity == s for f in before) for s in order}
    print("# Remediation register\n")
    print(f"Found {a.found}. Due dates: " + ", ".join(f"{s} {d} days" for s, d in SLA_DAYS.items()) + ".\n")
    print("| Severity | Count |\n|---|---|")
    for s in order:
        print(f"| {s} | {counts[s]} |")
    fixed = sum(f.key not in still_open for f in before)
    print(f"\n**{fixed} of {len(before)} fixed. {len(after)} open in the latest scan.**\n")
    print("| # | Severity | Tool | Rule | Where | Finding | Due | Status |")
    print("|---|---|---|---|---|---|---|---|")
    for i, f in enumerate(before, 1):
        due = a.found + timedelta(days=SLA_DAYS[f.severity])
        status = "open" if f.key in still_open else f"fixed in `{fix_commit(f) or '?'}`"
        print(f"| {i} | {f.severity} | {f.tool} | {f.rule} | `{f.where}` | {f.title} | {due} | {status} |")
    risks = Path(__file__).resolve().parent.parent / "docs" / "accepted-risks.md"
    if risks.exists():
        print("\n" + risks.read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
