"""Licence gate for third-party dependencies. Reads the licence each installed Python package
declares (for the packages pinned in requirements.lock) and the licence recorded for each npm
package in apps/web/package-lock.json, and fails on a denied or undeclared licence.

This checks what packages declare about themselves. It is not legal advice and does not read
licence texts. Services the stack talks to over the network (PostgreSQL, Neo4j Community under
GPLv3) are not linked dependencies and are outside this check.
"""
import argparse
import json
import re
import sys
from importlib import metadata
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]

# Order matters: the first family that matches decides.
DENIED = [("AGPL", r"\bAGPL|Affero"), ("SSPL", r"\bSSPL|Server Side Public"), ("BUSL", r"\bBUSL|Business Source"),
          ("Commons Clause", r"Commons Clause"), ("proprietary", r"Proprietary|UNLICENSED|All Rights Reserved")]
WEAK_COPYLEFT = [("LGPL", r"\bLGPL|Lesser General Public"), ("MPL", r"\bMPL|Mozilla Public"), ("EPL", r"\bEPL|Eclipse Public")]
STRONG_COPYLEFT = [("GPL", r"\bGPL|GNU General Public")]
PERMISSIVE = [("MIT", r"\bMIT\b"), ("Apache", r"Apache"), ("BSD", r"\bBSD|0BSD"), ("ISC", r"\bISC\b"),
              ("PSF", r"\bPSF|Python Software Foundation"), ("Unlicense", r"Unlicense|Public Domain|\bCC0"),
              ("Zlib", r"\bZlib\b"), ("HPND", r"\bHPND|Historical Permission"), ("BlueOak", r"BlueOak"),
              ("CC-BY", r"\bCC-BY-[34]"), ("W3C", r"\bW3C-(19980720|20021231|20150513)\b")]

# Packages whose metadata declares no usable licence, checked by hand. name -> (licence, where it was checked).
REVIEWED: dict[str, tuple[str, str]] = {
    # Pulled in by pyshacl; its classifier says only "OSI Approved". Permissive, needs the notice kept with copies.
    "owlrl": ("W3C-20150513", "License field of the package metadata and the LICENSE.txt shipped in the wheel (7.6.2)"),
}


def classify(text: str | None) -> tuple[str, str]:
    """(verdict, family). Verdict is allow, weak-copyleft, deny or unknown."""
    if not text or not text.strip() or text.strip().upper() in ("UNKNOWN", "NONE"):
        return "unknown", ""
    for verdict, table in (("deny", DENIED), ("weak-copyleft", WEAK_COPYLEFT), ("deny", STRONG_COPYLEFT),
                           ("allow", PERMISSIVE)):
        for family, pattern in table:
            if re.search(pattern, text, re.IGNORECASE):
                # "MIT OR GPL-2.0" lets the user choose the permissive option.
                if verdict == "deny" and re.search(r"\bOR\b", text) and classify(
                        re.sub(pattern + r"[\w.\-+]*", "", text, flags=re.IGNORECASE))[0] == "allow":
                    continue
                return verdict, family
    return "unknown", ""


def python_packages(lock: Path) -> list[dict[str, Any]]:
    names = sorted({m.group(1) for line in lock.read_text().splitlines()
                    if (m := re.match(r"^([A-Za-z0-9_.\-]+)==", line.strip()))})
    out = []
    for name in names:
        try:
            md = metadata.metadata(name)
        except metadata.PackageNotFoundError:
            out.append({"ecosystem": "python", "name": name, "declared": None, "verdict": "unknown",
                        "family": "", "note": "not installed"})
            continue
        classifiers = [c.split("::")[-1].strip() for c in md.get_all("Classifier") or [] if c.startswith("License ::")]
        declared = md.get("License-Expression") or "; ".join(classifiers) or (md.get("License") or "").strip().split("\n")[0][:200]
        verdict, family = classify(declared)
        out.append({"ecosystem": "python", "name": name, "version": md.get("Version"), "declared": declared or None,
                    "verdict": verdict, "family": family})
    return out


def npm_packages(lock: Path) -> list[dict[str, Any]]:
    out = []
    for path, pkg in sorted(json.loads(lock.read_text()).get("packages", {}).items()):
        if not path:
            continue  # the project itself
        verdict, family = classify(pkg.get("license") if isinstance(pkg.get("license"), str) else None)
        out.append({"ecosystem": "npm", "name": path.split("node_modules/")[-1], "version": pkg.get("version"),
                    "declared": pkg.get("license"), "verdict": verdict, "family": family, "build_only": bool(pkg.get("dev"))})
    return out


def evaluate(packages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    for p in packages:
        if p["verdict"] == "unknown" and p["name"] in REVIEWED:
            licence, where = REVIEWED[p["name"]]
            p["verdict"], p["family"] = classify(licence)
            p["declared"], p["note"] = licence, f"reviewed by hand: {where}"
    return [p for p in packages if p["verdict"] in ("deny", "unknown")]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--json", help="also write the full inventory to this file")
    args = ap.parse_args(argv)
    packages = python_packages(ROOT / "requirements.lock") + npm_packages(ROOT / "apps/web/package-lock.json")
    failures = evaluate(packages)
    if args.json:
        Path(args.json).write_text(json.dumps(packages, indent=1, sort_keys=True))
    counts: dict[str, int] = {}
    for p in packages:
        counts[p["verdict"]] = counts.get(p["verdict"], 0) + 1
    print(f"{len(packages)} packages: " + ", ".join(f"{v} {k}" for k, v in sorted(counts.items())))
    for p in packages:
        if p["verdict"] == "weak-copyleft":
            print(f"  weak copyleft (allowed, unmodified use): {p['ecosystem']} {p['name']} [{p['declared']}]")
    for p in failures:
        print(f"  FAIL {p['verdict']}: {p['ecosystem']} {p['name']} {p.get('version') or ''} [{p['declared']}]")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
