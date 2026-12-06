"""CPE 2.3 formatted-string parsing and conversion of NVD applicability data.

Only the parts the matcher can act on are kept. Nothing here guesses: whatever cannot be
represented precisely is carried as a flag that downgrades a match to "candidate".
"""
import re
from typing import Any

_SPLIT = re.compile(r"(?<!\\):")
_FIELDS = ("part", "vendor", "product", "version", "update", "edition", "language", "sw_edition",
           "target_sw", "target_hw", "other")


def parse_cpe23(name: str | None) -> dict[str, str] | None:
    """Parse ``cpe:2.3:part:vendor:product:version:update:...``; None if it is not a CPE 2.3 name."""
    if not name or not name.startswith("cpe:2.3:"):
        return None
    parts = _SPLIT.split(name)
    if len(parts) != 13 or parts[2] not in ("a", "o", "h"):
        return None
    out = {k: re.sub(r"\\(.)", r"\1", v).lower() for k, v in zip(_FIELDS, parts[2:], strict=True)}
    return out if out["vendor"] not in ("", "*", "-") and out["product"] not in ("", "*", "-") else None


def affected_from_nvd(configurations: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Flatten NVD ``configurations`` into the matcher's affected entries (vulnerable CPEs only).

    * an AND configuration (e.g. application X when running on platform Y) sets
      ``platform_condition``: the inventory cannot confirm the combination;
    * a negated node, or a CPE restricted by edition / target fields, sets ``qualifier``;
    * a wildcard version without bounds is NVD's statement that every version is affected.
    """
    out: dict[str, dict[str, Any]] = {}
    for cfg in configurations or []:
        nodes = cfg.get("nodes") or []
        conditional = cfg.get("operator") == "AND" or len(nodes) > 1 and any(
            not m.get("vulnerable") for n in nodes for m in n.get("cpeMatch") or [])
        for node in nodes:
            node_and = node.get("operator") == "AND" and len(node.get("cpeMatch") or []) > 1
            for m in node.get("cpeMatch") or []:
                cpe = parse_cpe23(m.get("criteria"))
                if not m.get("vulnerable") or cpe is None:
                    continue
                e: dict[str, Any] = {"vendor": cpe["vendor"], "product": cpe["product"], "part": cpe["part"]}
                for src, dst in (("versionStartIncluding", "version_start_including"),
                                 ("versionStartExcluding", "version_start_excluding"),
                                 ("versionEndExcluding", "version_end_excluding"),
                                 ("versionEndIncluding", "version_end_including")):
                    if m.get(src) is not None:
                        e[dst] = str(m[src])
                bounded = len(e) > 3
                if cpe["version"] not in ("*", "-"):
                    e["version_exact"] = cpe["version"]
                    if cpe["update"] not in ("*", "-"):
                        e["update"] = cpe["update"]
                elif not bounded and cpe["version"] == "*":
                    e["all_versions"] = True
                if conditional or node_and:
                    e["platform_condition"] = True
                if node.get("negate") or any(cpe[k] not in ("*", "-") for k in _FIELDS[5:]):
                    e["qualifier"] = True
                out[repr(sorted(e.items()))] = e
    return list(out.values())
