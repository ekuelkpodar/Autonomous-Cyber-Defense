"""Report container image pins whose tag now points at a different digest upstream.

Every image in this repository is pinned as ``name:tag@sha256:...`` (a test enforces it), so a pin never
moves by itself and can fall behind security updates. This script reads the pins, asks the registry
what each tag points at today and reports the difference. It changes nothing: bumping a digest stays
a reviewed code change (docs/runbook.md, Container images).

  python scripts/check_image_digests.py            # exit 1 when a pin is stale, 2 when a tag could not be resolved
  python scripts/check_image_digests.py --list     # print the pinned references, one per line, without network
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REF = re.compile(
    r"(?:^\s*FROM\s+(?:--platform=\S+\s+)?|^\s*image:\s*|docker run .*?\s)"
    r"((?:[a-z0-9.\-]+/)*[a-z0-9.\-]+:[A-Za-z0-9._\-]+(?:@sha256:[0-9a-f]{64})?)(?:\s+AS\s+\S+)?\s*$", re.M | re.I)
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
# Base images of the application image. They are scanned as part of the built image, not on their own.
BUILD_STAGE_FILES = {"Dockerfile"}


def image_files(root: Path = ROOT) -> list[Path]:
    return [root / "infra/Dockerfile", root / "Makefile", *sorted((root / "infra").glob("*.yml")),
            *sorted((root / ".github/workflows").glob("*.yml"))]


def collect(root: Path = ROOT) -> list[tuple[str, str]]:
    """(file name, reference) for every image reference in the build, Compose, CI and make files."""
    return [(f.name, m.group(1)) for f in image_files(root) if f.exists() for m in REF.finditer(f.read_text())]


def pins(found: list[tuple[str, str]]) -> dict[str, dict]:
    """image:tag -> {digest, files, base}. Unpinned references and double pins are the pin test's business."""
    out: dict[str, dict] = {}
    for name, ref in found:
        if "@" not in ref:
            continue
        tag, digest = ref.split("@", 1)
        p = out.setdefault(tag, {"digest": digest, "files": [], "base": True})
        if name not in p["files"]:
            p["files"].append(name)
        p["base"] = p["base"] and name in BUILD_STAGE_FILES
    return out


def registry_digest(tag: str) -> str:
    """Digest the registry serves for a tag today (the manifest list digest for a multi-platform image)."""
    r = subprocess.run(["docker", "buildx", "imagetools", "inspect", tag, "--format", "{{.Manifest.Digest}}"],
                       capture_output=True, text=True, timeout=120, check=False)
    if r.returncode != 0:
        raise RuntimeError((r.stderr or r.stdout).strip().splitlines()[-1] if (r.stderr or r.stdout).strip() else "no output")
    return r.stdout.strip()


def check(pinned: dict[str, dict], resolve: Callable[[str], str] = registry_digest) -> list[dict]:
    """One row per pinned image. A tag that cannot be resolved is 'unresolved', never 'current'."""
    rows = []
    for tag in sorted(pinned):
        row = {"image": tag, "pinned": pinned[tag]["digest"], "files": pinned[tag]["files"], "upstream": None}
        try:
            upstream = resolve(tag)
        except Exception as exc:  # noqa: BLE001 - any resolver failure is reported, not raised
            row.update(status="unresolved", reason=str(exc)[:200])
        else:
            if not DIGEST.match(upstream or ""):
                row.update(status="unresolved", reason="resolver did not return a sha256 digest")
            else:
                row.update(upstream=upstream, status="current" if upstream == row["pinned"] else "stale")
        rows.append(row)
    return rows


def exit_code(rows: list[dict]) -> int:
    if any(r["status"] == "stale" for r in rows):
        return 1
    if not rows:
        return 2                                  # no pin was found, so nothing was checked: not a pass
    return 2 if any(r["status"] == "unresolved" for r in rows) else 0


def markdown(rows: list[dict]) -> str:
    lines = ["| image | status | pinned | upstream today |", "|---|---|---|---|"]
    for r in rows:
        lines.append(f"| `{r['image']}` | {r['status']} | `{r['pinned'][:19]}…` | "
                     + (f"`{r['upstream'][:19]}…`" if r["upstream"] else r.get("reason", "")) + " |")
    stale = [r["image"] for r in rows if r["status"] == "stale"]
    lines.append("")
    lines.append(f"{len(stale)} of {len(rows)} pins are behind their tag: {', '.join(stale)}. Replace the digest everywhere "
                 "(docs/runbook.md, Container images)." if stale else
                 "No pinned image was found in the files read, so nothing was checked. That is not a pass." if not rows else
                 f"No pin is behind its tag ({sum(r['status'] == 'current' for r in rows)} of {len(rows)} resolved).")
    lines.append("A current pin says only that the tag has not moved; it says nothing about vulnerabilities in the image.")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--list", action="store_true", help="print pinned references (name@digest) and exit; no network")
    ap.add_argument("--services", action="store_true", help="with --list: only images run as published, not build stages")
    ap.add_argument("--json", type=Path, help="also write the rows as JSON")
    ap.add_argument("--summary", type=Path, help="also append a markdown table to this file")
    a = ap.parse_args(argv)
    pinned = pins(collect())
    if a.list:
        for tag in sorted(pinned):
            if not (a.services and pinned[tag]["base"]):
                print(f"{tag.rsplit(':', 1)[0]}@{pinned[tag]['digest']}")
        return 0
    rows = check(pinned)
    for r in rows:
        print(f"{r['status']:<10} {r['image']}  pinned {r['pinned']}"
              + (f"  upstream {r['upstream']}" if r["status"] == "stale" else "")
              + (f"  ({r['reason']})" if r["status"] == "unresolved" else ""))
    if a.json:
        a.json.write_text(json.dumps(rows, indent=2) + "\n")
    if a.summary:
        with a.summary.open("a") as fh:
            fh.write(markdown(rows))
    return exit_code(rows)


if __name__ == "__main__":
    sys.exit(main())
