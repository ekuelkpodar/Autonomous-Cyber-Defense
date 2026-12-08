"""Summarise grype JSON reports by severity, and say how many findings have a fix.

Used in CI for the images this project runs as published (PostgreSQL, Neo4j, the collector). Those
scans are reports: a finding there cannot be fixed in this repository, only by moving the pin to a
newer upstream image, so they do not gate the build. A file that is missing or unreadable is reported
as 'not scanned', never as clean.

  python scripts/scan_summary.py scan-postgres.json scan-neo4j.json [--summary FILE] [--json FILE]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SEVERITIES = ("critical", "high", "medium", "low", "negligible", "unknown")


def summarise(doc: dict) -> dict:
    """Counts per severity over distinct (vulnerability, package, version), and the same for fixable ones."""
    seen: set[tuple] = set()
    total = dict.fromkeys(SEVERITIES, 0)
    fixable = dict.fromkeys(SEVERITIES, 0)
    for m in doc.get("matches") or []:
        v, art = m.get("vulnerability") or {}, m.get("artifact") or {}
        key = (v.get("id"), art.get("name"), art.get("version"))
        if key in seen:
            continue
        seen.add(key)
        sev = str(v.get("severity") or "unknown").lower()
        sev = sev if sev in total else "unknown"
        total[sev] += 1
        if (v.get("fix") or {}).get("state") == "fixed":
            fixable[sev] += 1
    target = ((doc.get("source") or {}).get("target") or {})
    return {"scanned": True, "target": target.get("userInput") if isinstance(target, dict) else str(target),
            "findings": sum(total.values()), "by_severity": total, "fixable_by_severity": fixable,
            "db_built": ((doc.get("descriptor") or {}).get("db") or {}).get("built")}


def load(path: Path) -> dict:
    try:
        doc = json.loads(path.read_text())
        if not isinstance(doc, dict) or "matches" not in doc:
            raise ValueError("not a grype report")
    except (OSError, ValueError) as exc:
        return {"scanned": False, "file": path.name, "reason": type(exc).__name__}
    return {"file": path.name, **summarise(doc)}


def markdown(rows: list[dict]) -> str:
    lines = ["| report | critical | high | medium | low | other | fixable high or critical |", "|---|---|---|---|---|---|---|"]
    for r in rows:
        if not r["scanned"]:
            lines.append(f"| `{r['file']}` | not scanned ({r['reason']}) | | | | | |")
            continue
        s, f = r["by_severity"], r["fixable_by_severity"]
        lines.append(f"| `{r['file']}` | {s['critical']} | {s['high']} | {s['medium']} | {s['low']} | "
                     f"{s['negligible'] + s['unknown']} | {f['critical'] + f['high']} |")
    lines += ["", "Report only: these images run as published, so a finding is acted on by moving the pin to a newer "
              "upstream image. Zero findings means the scanner's database listed none, not that the image is free of them."]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("reports", nargs="+", type=Path)
    ap.add_argument("--summary", type=Path)
    ap.add_argument("--json", type=Path)
    a = ap.parse_args(argv)
    rows = [load(p) for p in a.reports]
    text = markdown(rows)
    print(text, end="")
    if a.summary:
        with a.summary.open("a") as fh:
            fh.write(text)
    if a.json:
        a.json.write_text(json.dumps(rows, indent=2) + "\n")
    return 0 if all(r["scanned"] for r in rows) else 2


if __name__ == "__main__":
    sys.exit(main())
