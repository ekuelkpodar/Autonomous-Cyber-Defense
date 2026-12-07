"""CycloneDX JSON parsing for SBOM import.

An SBOM is tenant-supplied, untrusted data. Nothing in it is fetched, executed or resolved against
the network. Only what the matcher can use is kept: name, version, package URL and CPE. A vendor or
product is taken from a CPE when the document carries one and is never guessed from a package URL.
"""
import re
from typing import Any
from urllib.parse import unquote

from packages.connectors.cpe import parse_cpe23

PARSER_VERSION = "cyclonedx-json-1.0"
SPEC_VERSIONS = ("1.4", "1.5", "1.6")
MAX_COMPONENTS = 20000
MAX_DEPTH = 10
_TYPE = re.compile(r"^[a-z][a-z0-9.+-]*$")


class SbomError(ValueError):
    """The document as a whole is not a usable CycloneDX JSON SBOM."""


def parse_purl(purl: str) -> dict[str, Any]:
    """Parse ``pkg:type/namespace/name@version?qualifiers#subpath``. Raises ValueError if malformed."""
    if not isinstance(purl, str) or len(purl) > 1000 or not purl.startswith("pkg:"):
        raise ValueError("a package URL starts with 'pkg:'")
    rest = purl[4:].lstrip("/")
    rest, _, subpath = rest.partition("#")
    rest, _, query = rest.partition("?")
    ptype, sep, path = rest.partition("/")
    ptype = ptype.lower()
    if not sep or not _TYPE.match(ptype):
        raise ValueError("package URL has no valid type")
    path, at, version = path.rpartition("@") if "@" in path else (path, "", "")
    segments = [unquote(s) for s in path.strip("/").split("/")]
    if not segments or any(not s for s in segments):
        raise ValueError("package URL has no name")
    if at and not version:
        raise ValueError("package URL has an empty version")
    qualifiers = {}
    for pair in filter(None, query.split("&")):
        k, eq, v = pair.partition("=")
        if not eq or not k:
            raise ValueError("package URL has a malformed qualifier")
        qualifiers[k.lower()] = unquote(v)
    return {"type": ptype, "namespace": "/".join(segments[:-1]) or None, "name": segments[-1],
            "version": unquote(version) or None, "qualifiers": qualifiers, "subpath": unquote(subpath) or None}


def purl_base(purl: str | None) -> str | None:
    """``pkg:type/namespace/name`` without version, qualifiers or subpath, as the matcher compares
    it; None when there is no usable package URL. Everything is lower-cased (and PyPI names get
    ``_`` and ``.`` folded to ``-``, as that index does). Lower-casing is exact for npm, PyPI,
    NuGet and most others; for the few case-sensitive types it can equate two names that differ
    only in case, which is why this is a comparison key and never shown as the package's name."""
    if not purl:
        return None
    try:
        p = parse_purl(purl)
    except ValueError:
        return None
    name = p["name"].lower()
    if p["type"] == "pypi":
        name = re.sub(r"[-_.]+", "-", name)
    return "pkg:" + "/".join(x for x in (p["type"], (p["namespace"] or "").lower(), name) if x)


def _flatten(components: Any, depth: int = 0) -> list[Any]:
    if not isinstance(components, list):
        raise SbomError("'components' must be a list")
    if depth > MAX_DEPTH:
        raise SbomError(f"components are nested deeper than {MAX_DEPTH} levels")
    out: list[Any] = []
    for c in components:
        out.append(c)
        if isinstance(c, dict) and c.get("components") is not None:
            out += _flatten(c["components"], depth + 1)
        if len(out) > MAX_COMPONENTS:
            raise SbomError(f"more than {MAX_COMPONENTS} components")
    return out


def parse_cyclonedx(doc: Any) -> dict[str, Any]:
    """Return {"meta", "components", "rejected"}. ``rejected`` holds (reason, raw) pairs for single
    components that cannot be used; the rest of the document is still imported."""
    if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX":
        raise SbomError("not a CycloneDX JSON document (bomFormat must be 'CycloneDX')")
    if doc.get("specVersion") not in SPEC_VERSIONS:
        raise SbomError(f"unsupported specVersion; supported: {', '.join(SPEC_VERSIONS)}")
    subject = (doc.get("metadata") or {}).get("component") or {}
    meta = {"spec_version": doc["specVersion"], "serial_number": str(doc.get("serialNumber") or "")[:200] or None,
            "bom_version": doc.get("version") if isinstance(doc.get("version"), int) else None,
            "timestamp": str((doc.get("metadata") or {}).get("timestamp") or "")[:40] or None,
            "subject": str(subject.get("name") or "")[:300] or None if isinstance(subject, dict) else None}
    accepted: dict[tuple[str, str | None], dict[str, Any]] = {}
    rejected: list[tuple[str, Any]] = []
    for raw in _flatten([] if doc.get("components") is None else doc["components"]):
        comp = {k: v for k, v in raw.items() if k != "components"} if isinstance(raw, dict) else raw
        try:
            c = _component(comp)
        except ValueError as e:
            rejected.append((str(e), comp))
            continue
        accepted.setdefault((c["display_name"], c["version"]), c)        # the same package listed twice counts once
    return {"meta": meta, "components": list(accepted.values()), "rejected": rejected}


def _text(raw: dict[str, Any], key: str, limit: int) -> str | None:
    v = raw.get(key)
    if v is None:
        return None
    if not isinstance(v, str) or len(v) > limit:
        raise ValueError(f"{key} must be text of at most {limit} characters")
    return v.strip() or None


def _component(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError("component is not an object")
    name, version = _text(raw, "name", 300), _text(raw, "version", 200)
    if not name:
        raise ValueError("component has no name")
    purl, cpe = _text(raw, "purl", 1000), _text(raw, "cpe", 500)
    vendor = product = None
    if purl:
        p = parse_purl(purl)
        if p["version"] and version and p["version"] != version:
            raise ValueError("package URL version differs from the component version")
        version = version or p["version"]
    if cpe:
        parsed = parse_cpe23(cpe)
        if parsed is None:
            raise ValueError("cpe is not a CPE 2.3 name with a vendor and product")
        vendor, product = parsed["vendor"], parsed["product"]
        if version and parsed["version"] not in ("*", "-") and parsed["version"] != version.lower():
            raise ValueError("cpe version differs from the component version")
    group = _text(raw, "group", 300)
    return {"name": name, "version": version, "purl": purl, "cpe": cpe, "vendor": vendor, "product": product,
            "bom_ref": _text(raw, "bom-ref", 500), "type": _text(raw, "type", 50),
            "display_name": f"{group}/{name}" if group else name}
