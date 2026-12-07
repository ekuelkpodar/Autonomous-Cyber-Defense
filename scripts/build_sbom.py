"""Write a CycloneDX 1.5 JSON SBOM for this repository from its two lockfiles
(requirements.lock and apps/web/package-lock.json). No network and no extra tooling.

What it is: the pinned, direct and transitive packages the lockfiles name, with the licence each
declares. What it is not: a scan of the built container image (base-image and operating-system
packages are not listed), and it is not signed. The output is deterministic for given lockfiles.
"""
import argparse
import base64
import json
import re
import sys
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from packages.core.hashing import sha256_bytes  # noqa: E402
from scripts.check_licenses import npm_packages, python_packages  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
GENERATOR = "acip-build-sbom-1.0"


def _licences(declared: Any) -> list[dict[str, Any]]:
    return [{"license": {"name": str(declared)[:200]}}] if isinstance(declared, str) and declared else []


def _pypi(p: dict[str, Any]) -> dict[str, Any]:
    name = re.sub(r"[-_.]+", "-", p["name"]).lower()
    purl = f"pkg:pypi/{name}@{quote(str(p['version']), safe='.-_~')}"
    return {"type": "library", "bom-ref": purl, "name": p["name"], "version": str(p["version"]), "purl": purl,
            "scope": "required", "licenses": _licences(p["declared"])}


def _npm(p: dict[str, Any], integrity: str | None) -> dict[str, Any]:
    name = p["name"]
    path = f"{quote(name.split('/')[0], safe='')}/{name.split('/', 1)[1]}" if name.startswith("@") else name
    purl = f"pkg:npm/{path}@{quote(str(p['version']), safe='.-_~')}"
    comp: dict[str, Any] = {"type": "library", "bom-ref": purl, "name": name, "version": str(p["version"]), "purl": purl,
                            # Build-only packages are not shipped in the image; CycloneDX calls that "excluded".
                            "scope": "excluded" if p.get("build_only") else "required", "licenses": _licences(p["declared"])}
    if integrity and integrity.startswith("sha512-"):
        comp["hashes"] = [{"alg": "SHA-512", "content": base64.b64decode(integrity[7:]).hex()}]
    return comp


def build(root: Path = ROOT) -> dict[str, Any]:
    lock_py, lock_npm = root / "requirements.lock", root / "apps/web/package-lock.json"
    integrity = {path.split("node_modules/")[-1] + "@" + str(pkg.get("version")): pkg.get("integrity")
                 for path, pkg in json.loads(lock_npm.read_text()).get("packages", {}).items() if path}
    components = [_pypi(p) for p in python_packages(lock_py) if p.get("version")]
    components += [_npm(p, integrity.get(f"{p['name']}@{p['version']}")) for p in npm_packages(lock_npm) if p.get("version")]
    unique = {c["bom-ref"]: c for c in components}
    components = [unique[k] for k in sorted(unique)]
    digest = sha256_bytes(lock_py.read_bytes() + b"\0" + lock_npm.read_bytes())
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, 'acip-sbom:' + digest)}",
        "metadata": {
            "tools": [{"name": GENERATOR}],
            "component": {"type": "application", "bom-ref": "acip", "name": "acip"},
            "properties": [{"name": "acip:lockfiles-sha256", "value": digest},
                           {"name": "acip:coverage", "value": "lockfile packages only; no base image or OS packages; unsigned"}]},
        "components": components}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-o", "--output", default="sbom.cdx.json")
    args = ap.parse_args(argv)
    doc = build()
    Path(args.output).write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    shipped = sum(1 for c in doc["components"] if c["scope"] == "required")
    print(f"{args.output}: {len(doc['components'])} components ({shipped} shipped, {len(doc['components']) - shipped} build-only)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
