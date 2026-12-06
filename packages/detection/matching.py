"""Version-aware matching of inventory components to advisories.

A confirmed ("open") finding requires an exact vendor+product identity match AND a parseable
version inside a declared affected range. A product-name-only match, or an unparseable version,
is a "candidate" that needs human review. A version outside the range produces nothing.
"""
import re
from typing import Any

MATCHER_VERSION = "matcher-1.0"


def parse_version(v: str | None) -> tuple[int, ...] | None:
    if not v or not re.fullmatch(r"\d+(\.\d+){0,5}", v.strip()):
        return None
    return tuple(int(p) for p in v.strip().split("."))


def _norm(s: str | None) -> str | None:
    return s.strip().lower().replace(" ", "_") if s else None


def _in_range(ver: tuple[int, ...], rng: dict[str, Any]) -> bool | None:
    """True/False if decidable, None if the range itself cannot be parsed."""
    bounds = {}
    for key in ("version_start_including", "version_end_excluding", "version_end_including"):
        if rng.get(key) is not None:
            parsed = parse_version(rng[key])
            if parsed is None:
                return None
            bounds[key] = parsed
    if not bounds:
        return None  # no version constraint declared: cannot confirm applicability
    width = max(len(ver), *(len(b) for b in bounds.values()))
    pad = lambda t: t + (0,) * (width - len(t))  # noqa: E731
    v = pad(ver)
    if "version_start_including" in bounds and v < pad(bounds["version_start_including"]):
        return False
    if "version_end_excluding" in bounds and v >= pad(bounds["version_end_excluding"]):
        return False
    if "version_end_including" in bounds and v > pad(bounds["version_end_including"]):
        return False
    return True


def match_component(component: dict[str, Any], advisory: dict[str, Any]) -> dict[str, Any] | None:
    """Return {status, match_basis, confidence} or None when there is no supportable match."""
    c_vendor, c_product = _norm(component.get("vendor")), _norm(component.get("product"))
    c_name = _norm(component.get("name"))
    ver = parse_version(component.get("component_version"))
    best: dict[str, Any] | None = None
    for rng in advisory.get("affected") or []:
        a_vendor, a_product = _norm(rng.get("vendor")), _norm(rng.get("product"))
        if not a_product:
            continue
        identity = bool(c_vendor and c_product and c_vendor == a_vendor and c_product == a_product)
        # A declared vendor that contradicts the advisory rules the match out entirely.
        name_only = (not identity and a_product in (c_product, c_name)
                     and (c_vendor is None or c_vendor == a_vendor))
        if not identity and not name_only:
            continue
        if identity and ver is not None:
            inside = _in_range(ver, rng)
            if inside is True:
                return {"status": "open", "match_basis": "vendor_product+version_range", "confidence": 0.9}
            if inside is False:
                continue
            cand = {"status": "candidate", "match_basis": "vendor_product, range_undecidable",
                    "confidence": 0.4}
        elif identity:
            cand = {"status": "candidate", "match_basis": "vendor_product, version_unparseable",
                    "confidence": 0.4}
        else:
            if ver is not None and _in_range(ver, rng) is False:
                continue
            cand = {"status": "candidate", "match_basis": "product_name_only", "confidence": 0.2}
        if best is None or cand["confidence"] > best["confidence"]:
            best = cand
    return best
