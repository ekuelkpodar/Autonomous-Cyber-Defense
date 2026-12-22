"""Version-aware matching of inventory components to advisories.

A confirmed ("open") finding requires an exact vendor+product identity match AND a version the
advisory decidably covers (a range, an exact version, or an explicit all-versions statement).
Anything weaker is a "candidate" that needs human review: a product-name-only match, a version
that cannot be parsed, a range that cannot be parsed, or applicability that depends on something
the inventory does not record (a platform combination, an edition, an update level). A version
decidably outside every declared range produces nothing.

Affected-entry keys: vendor, product, version_start_including, version_start_excluding,
version_end_excluding, version_end_including, version_exact, update, all_versions,
platform_condition, qualifier. See packages/connectors/cpe.py for how NVD data maps onto them.

An entry that carries ``purl`` (see packages/connectors/osv.py) is matched on the package URL
instead: the component's own package URL, without its version, must equal it. That identity is as
strong as vendor+product, so the same rule applies: a listed version or a decidable range confirms,
anything undecidable is a candidate. Such an entry may also carry ``versions`` (exact strings).
Its versions are ordered by the ecosystem's own rules where packages/detection/versions.py knows
them (Semantic Versioning, PEP 440, Debian), and as dotted numbers otherwise.
"""
import re
from typing import Any

from packages.connectors.cpe import parse_cpe23
from packages.connectors.sbom import purl_base
from packages.detection.versions import SCHEMES, scheme_for

MATCHER_VERSION = "matcher-1.5"
ALIAS_CONFIDENCE_CAP = 0.85
ALIAS_TOKEN = re.compile(r"[a-z0-9][a-z0-9._+\-]{0,99}")
_VER = re.compile(r"(\d+(?:\.\d+){0,5})([a-z])?")
_BOUNDS = ("version_start_including", "version_start_excluding", "version_end_excluding", "version_end_including")


def parse_version(v: str | None) -> tuple[int, ...] | None:
    """Dotted numeric versions, optionally with one trailing letter (``1.0.1g``), which orders
    after the bare number. Anything else (``12.1-55.300``, ``9.0.0.M1``) is not comparable here."""
    m = _VER.fullmatch(v.strip().lower()) if v else None
    if not m:
        return None
    nums = tuple(int(p) for p in m.group(1).split("."))
    # The letter makes the last number a little larger: 1.0.1g is after 1.0.1 and before 1.0.2. It must not become a
    # further number, or 2.4a would be the same version as 2.4.1.
    return (*nums[:-1], nums[-1] + (ord(m.group(2)) - 96) / 100) if m.group(2) else nums


def _norm(s: str | None) -> str | None:
    return s.strip().lower().replace(" ", "_") if s else None


def _pad(*versions: tuple[int, ...]) -> list[tuple[int, ...]]:
    width = max(len(v) for v in versions)
    return [v + (0,) * (width - len(v)) for v in versions]


def _covers(ver: tuple[int, ...], rng: dict[str, Any]) -> tuple[bool | None, str]:
    """(decision, basis). Decision is True/False when decidable, None when it is not."""
    if rng.get("version_exact") is not None:
        exact = parse_version(rng["version_exact"])
        if exact is None:
            return None, "exact_version_unparseable"
        a, b = _pad(ver, exact)
        if a != b:
            return False, ""
        if rng.get("update") not in (None, "*", "-"):
            return None, "update_level_unverified"
        return True, "exact_version"
    bounds = {}
    for key in _BOUNDS:
        if rng.get(key) is not None:
            parsed = parse_version(rng[key])
            if parsed is None:
                return None, "range_undecidable"
            bounds[key] = parsed
    if not bounds:
        # Only an explicit all-versions statement confirms applicability without a range.
        return (True, "all_versions") if rng.get("all_versions") else (None, "range_undecidable")
    v, *padded = _pad(ver, *bounds.values())
    b = dict(zip(bounds, padded, strict=True))
    if "version_start_including" in b and v < b["version_start_including"]:
        return False, ""
    if "version_start_excluding" in b and v <= b["version_start_excluding"]:
        return False, ""
    if "version_end_excluding" in b and v >= b["version_end_excluding"]:
        return False, ""
    if "version_end_including" in b and v > b["version_end_including"]:
        return False, ""
    return True, "version_range"


def component_identity(component: dict[str, Any]) -> tuple[str | None, str | None, str | None]:
    """(vendor, product, version). Declared fields win; a CPE 2.3 name fills what is missing."""
    vendor, product = _norm(component.get("vendor")), _norm(component.get("product"))
    version = component.get("component_version")
    cpe = parse_cpe23(component.get("cpe"))
    if cpe:
        vendor, product = vendor or cpe["vendor"], product or cpe["product"]
        if not version and cpe["version"] not in ("*", "-"):
            version = cpe["version"]
            # An update field (rc1, sp2) puts the build before or after that version, and which is not known here.
            # Kept in the version so it is not compared as the plain release: the match becomes a candidate.
            if cpe.get("update") not in (None, "", "*", "-"):
                version = f"{version}-{cpe['update']}"
    return vendor, product, version


def _covers_by_scheme(version: str | None, rng: dict[str, Any], scheme: str) -> tuple[bool | None, str]:
    """Like ``_covers``, with the ordering of one package ecosystem. The basis names the scheme."""
    key = SCHEMES[scheme]
    v = key(version) if version else None
    if v is None:
        return None, "version_unparseable"
    bounds = {k: key(str(rng[k])) for k in _BOUNDS if rng.get(k) is not None}
    if any(b is None for b in bounds.values()):
        return None, "range_undecidable"
    if not bounds:
        return (True, "all_versions") if rng.get("all_versions") else (None, "range_undecidable")
    if "version_start_including" in bounds and v < bounds["version_start_including"]:
        return False, ""
    if "version_start_excluding" in bounds and v <= bounds["version_start_excluding"]:
        return False, ""
    if "version_end_excluding" in bounds and v >= bounds["version_end_excluding"]:
        return False, ""
    if "version_end_including" in bounds and v > bounds["version_end_including"]:
        return False, ""
    return True, f"{scheme}_range"


def _purl_key(component: dict[str, Any]) -> str | None:
    return _norm(purl_base(component.get("purl")))


def _match_purl(c_version: str | None, ver: tuple[int, ...] | None, rng: dict[str, Any]) -> dict[str, Any] | None:
    """Judge one package-URL entry whose identity already matched."""
    if c_version and c_version.strip() in (rng.get("versions") or ()):
        return {"status": "open", "match_basis": "purl+listed_version", "confidence": 0.9}
    if not rng.get("all_versions") and not any(rng.get(k) is not None for k in (*_BOUNDS, "version_exact")):
        # A list of versions only. The same version may be written another way (v1.2.3, 2.0 for 2.0.0): compare as
        # versions where both can be read. A component without any version is undecided, not "not affected"; one whose
        # version is simply not on the list is not matched by this entry.
        listed = [str(x) for x in rng.get("versions") or ()]
        if not listed:
            return None
        if not c_version or not c_version.strip():
            return {"status": "candidate", "match_basis": "purl, version_unparseable", "confidence": 0.4}
        mine = ver if ver is not None else parse_version(c_version.strip().lstrip("vV"))
        for x in listed:
            theirs = parse_version(x.strip().lstrip("vV"))
            if theirs is not None and mine is not None and _pad(mine, theirs)[0] == _pad(mine, theirs)[1]:
                return {"status": "open", "match_basis": "purl+listed_version", "confidence": 0.85}
        return None  # this version is not on the list
    if rng.get("all_versions") and not any(rng.get(k) is not None for k in _BOUNDS):
        # Every version is affected, so the component's version does not need to be understood.
        return {"status": "open", "match_basis": "purl+all_versions", "confidence": 0.8}
    scheme = scheme_for(rng.get("purl"), rng.get("range_type"))
    if scheme:
        covered, basis = _covers_by_scheme(c_version, rng, scheme)
    else:
        covered, basis = _covers(ver, rng) if ver is not None else (None, "version_unparseable")
    if covered is False:
        return None
    if covered is None:
        return {"status": "candidate", "match_basis": f"purl, {basis}", "confidence": 0.4}
    return {"status": "open", "match_basis": f"purl+{basis}", "confidence": 0.8 if basis == "all_versions" else 0.9}


def match_component(component: dict[str, Any], advisory: dict[str, Any]) -> dict[str, Any] | None:
    """Return {status, match_basis, confidence} or None when there is no supportable match."""
    c_vendor, c_product, c_version = component_identity(component)
    c_name = _norm(component.get("name"))
    ver = parse_version(c_version)
    c_purl = _purl_key(component)
    best: dict[str, Any] | None = None
    for rng in advisory.get("affected") or []:
        if rng.get("purl"):
            cand = _match_purl(c_version, ver, rng) if c_purl and _norm(rng["purl"]) == c_purl else None
            if cand and cand["status"] == "open":
                return cand
            if cand and (best is None or cand["confidence"] > best["confidence"]):
                best = cand
            continue
        a_vendor, a_product = _norm(rng.get("vendor")), _norm(rng.get("product"))
        if not a_product:
            continue
        identity = bool(c_vendor and c_product and c_vendor == a_vendor and c_product == a_product)
        # A declared vendor that contradicts the advisory rules the match out entirely.
        name_only = (not identity and a_product in (c_product, c_name)
                     and (c_vendor is None or c_vendor == a_vendor))
        if not identity and not name_only:
            continue
        covered, basis = _covers(ver, rng) if ver is not None else (None, "version_unparseable")
        if covered is False:
            continue
        unverified = [k for k in ("platform_condition", "qualifier") if rng.get(k)]
        if not identity:
            cand = {"status": "candidate", "match_basis": "product_name_only", "confidence": 0.2}
        elif covered is None:
            cand = {"status": "candidate", "match_basis": f"vendor_product, {basis}", "confidence": 0.4}
        elif unverified:
            cand = {"status": "candidate", "confidence": 0.5,
                    "match_basis": f"vendor_product+{basis}, {'+'.join(unverified)}_unverified"}
        else:
            return {"status": "open", "match_basis": f"vendor_product+{basis}",
                    "confidence": 0.8 if basis == "all_versions" else 0.9}
        if best is None or cand["confidence"] > best["confidence"]:
            best = cand
    return best


def advisory_products(advisory: dict[str, Any]) -> set[str]:
    """Product names an advisory declares; used to index advisories before matching."""
    return {p for p in (_norm(r.get("product")) for r in advisory.get("affected") or []) if p}


def component_keys(component: dict[str, Any]) -> set[str]:
    _, product, _ = component_identity(component)
    return {k for k in (product, _norm(component.get("name")), _purl_key(component)) if k}


def normalize_alias_token(value: str | None) -> str | None:
    """Vendor and product names as the matcher compares them; None when not a usable name."""
    token = _norm(value)
    return token if token and ALIAS_TOKEN.fullmatch(token) else None


def alias_for(component: dict[str, Any], aliases: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The tenant alias that applies to a component: its product (or name) must equal the alias's
    ``match_product`` and, when the alias names a vendor, the component's vendor must equal it.
    A vendor-specific alias wins over a vendor-independent one."""
    vendor, product, _ = component_identity(component)
    names = {n for n in (product, _norm(component.get("name"))) if n}
    best = None
    for a in aliases:
        if a["match_product"] not in names:
            continue
        if a["match_vendor"]:
            if a["match_vendor"] == vendor:
                return a
        elif best is None:
            best = a
    return best
