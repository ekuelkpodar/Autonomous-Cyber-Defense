"""Write a CycloneDX 1.5 JSON SBOM for this repository from its two lockfiles
(requirements.lock and apps/web/package-lock.json) and the base images the Dockerfile pins.
No network and no extra tooling.

What it is: the pinned, direct and transitive packages the lockfiles name, with the licence each
declares, and the base images by digest. With ``--os-packages`` (the output of
``make image-packages`` for a built image) it also lists the operating-system packages installed
in that image. What it is not: a vulnerability scan, and it is not signed. Without
``--os-packages`` no operating-system package is listed, and the SBOM says so. OS package
licences are not read. The output is deterministic for given inputs.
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
GENERATOR = "acip-build-sbom-1.1"
_FROM = re.compile(r"^FROM\s+(?:--platform=\S+\s+)?(\S+?)(?::([^\s@]+))?@(sha256:[0-9a-f]{64})(?:\s+AS\s+(\S+))?\s*$",
                   re.I | re.M)
_OS_NAME = re.compile(r"[a-z0-9][a-z0-9+.\-]*")


class SbomInputError(ValueError):
    """An input file is not what the builder expects; no SBOM is written."""


def base_images(dockerfile: Path) -> list[dict[str, Any]]:
    """Base images the Dockerfile pins by digest. The last stage is what ships; earlier stages
    only build, which CycloneDX calls "excluded"."""
    found = _FROM.findall(dockerfile.read_text())
    out = []
    for i, (repo, tag, digest, _stage) in enumerate(found):
        path = repo if "/" in repo else f"library/{repo}"
        purl = f"pkg:docker/{path}@{quote(digest, safe='')}" + (f"?tag={quote(tag, safe='.-_')}" if tag else "")
        out.append({"type": "container", "bom-ref": purl, "name": repo, "version": digest, "purl": purl,
                    "scope": "required" if i == len(found) - 1 else "excluded",
                    "properties": [{"name": "acip:image-tag", "value": tag or ""}]})
    return out


def os_packages(listing: str) -> tuple[str, list[dict[str, Any]]]:
    """Parse ``make image-packages`` output: a ``#os <id> <version>`` line, then one tab-separated
    line per package (name, version, architecture, source package, dpkg status). Only fully
    installed packages are listed. Returns (distribution, components)."""
    lines = listing.splitlines()
    head = lines[0].split() if lines else []
    if len(head) != 3 or head[0] != "#os" or not _OS_NAME.fullmatch(head[1]) or not re.fullmatch(r"[0-9][0-9.]*", head[2]):
        raise SbomInputError("the package list must start with '#os <distribution> <version>'")
    distro, release = head[1], head[2]
    out = []
    for n, line in enumerate(lines[1:], 2):
        if not line.strip():
            continue
        parts = [p.strip() for p in line.split("\t")]
        if len(parts) != 5 or not _OS_NAME.fullmatch(parts[0]) or not parts[1] or not _OS_NAME.fullmatch(parts[2]):
            raise SbomInputError(f"line {n} of the package list is not 'name, version, architecture, source, status'")
        name, version, arch, source, status = parts
        if not status.startswith("ii"):
            continue
        purl = (f"pkg:deb/{distro}/{quote(name, safe='.-_+')}@{quote(version, safe='.-_+~')}"
                f"?arch={arch}&distro={distro}-{release}")
        comp: dict[str, Any] = {"type": "library", "bom-ref": purl, "name": name, "version": version, "purl": purl,
                                "scope": "required"}
        if source and source != name:
            comp["properties"] = [{"name": "acip:source-package", "value": source}]
        out.append(comp)
    if not out:
        raise SbomInputError("the package list names no installed package")
    return f"{distro} {release}", out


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


def build(root: Path = ROOT, os_listing: str | None = None) -> dict[str, Any]:
    lock_py, lock_npm = root / "requirements.lock", root / "apps/web/package-lock.json"
    dockerfile = root / "infra/Dockerfile"
    integrity = {path.split("node_modules/")[-1] + "@" + str(pkg.get("version")): pkg.get("integrity")
                 for path, pkg in json.loads(lock_npm.read_text()).get("packages", {}).items() if path}
    components = [_pypi(p) for p in python_packages(lock_py) if p.get("version")]
    components += [_npm(p, integrity.get(f"{p['name']}@{p['version']}")) for p in npm_packages(lock_npm) if p.get("version")]
    images = base_images(dockerfile)
    components += images
    distro, os_comps = os_packages(os_listing) if os_listing is not None else (None, [])
    components += os_comps
    unique = {c["bom-ref"]: c for c in components}
    components = [unique[k] for k in sorted(unique)]
    digest = sha256_bytes(lock_py.read_bytes() + b"\0" + lock_npm.read_bytes())
    coverage = (f"lockfile packages; {len(images)} base image(s) by digest; "
                + (f"{len(os_comps)} OS packages of one built image ({distro})" if os_comps else "no OS packages")
                + "; unsigned; not a vulnerability scan")
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, 'acip-sbom:' + digest)}",
        "metadata": {
            "tools": [{"name": GENERATOR}],
            "component": {"type": "application", "bom-ref": "acip", "name": "acip"},
            "properties": [{"name": "acip:lockfiles-sha256", "value": digest},
                           {"name": "acip:dockerfile-sha256", "value": sha256_bytes(dockerfile.read_bytes())},
                           *([{"name": "acip:os-packages-sha256", "value": sha256_bytes(os_listing.encode())}]
                             if os_listing is not None else []),
                           {"name": "acip:coverage", "value": coverage}]},
        "components": components}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-o", "--output", default="sbom.cdx.json")
    ap.add_argument("--os-packages", help="file written by `make image-packages IMAGE=...` for a built image")
    args = ap.parse_args(argv)
    try:
        doc = build(os_listing=Path(args.os_packages).read_text() if args.os_packages else None)
    except (SbomInputError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    Path(args.output).write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    shipped = sum(1 for c in doc["components"] if c["scope"] == "required")
    print(f"{args.output}: {len(doc['components'])} components ({shipped} shipped, {len(doc['components']) - shipped} build-only); "
          + next(p["value"] for p in doc["metadata"]["properties"] if p["name"] == "acip:coverage"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
