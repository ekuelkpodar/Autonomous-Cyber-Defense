"""Suggest product aliases from the loaded reference data. A person confirms; nothing is created here.

For each software name in the tenant's inventory that has no alias and is not already a CPE
identity, a few mechanical spellings of the name are looked up among the product names the loaded
advisories declare. The rules are deliberately narrow, so that every suggestion can be explained
in one line:

* ``same_product_name``: the inventory name equals a CPE product, but the vendor is missing or
  written differently (``Apache Software Foundation`` versus ``apache``);
* ``separator_variant``: equal once ``-`` and ``.`` are read as ``_``;
* ``vendor_prefix_removed``: equal once the vendor's first word is taken off the front;
* ``version_suffix_removed``: equal once a trailing version is taken off.

What this cannot do: find a product whose CPE name is a different word (``httpd`` is
``http_server``); that still needs a person. It only knows products in the advisories that are
loaded, so with the bundled subset it knows very few. A suggestion says two names look alike, not
that they are the same software; when several vendors publish a product of that name, all are
listed and marked ambiguous.
"""
import re
from typing import Any

from sqlalchemy import Connection

from packages.core.db import rows
from packages.detection.matching import component_identity, normalize_alias_token

SUGGESTER_VERSION = "alias-suggest-1.0"
MAX_NAMES = 2000
MAX_SUGGESTIONS = 200
_VERSION_TAIL = re.compile(r"[-_ ]v?\d+(?:[._]\d+)*$")
BASIS_ORDER = ("same_product_name", "separator_variant", "vendor_prefix_removed", "version_suffix_removed")
NOTE = ("A suggestion means two names look alike in the loaded advisories, not that they are the same software. "
        "Nothing is applied until a person adds the alias.")


def _sep(s: str) -> str:
    return re.sub(r"[-.]", "_", s)


def variants(vendor: str | None, name: str) -> dict[str, str]:
    """Spellings of an inventory name to look up, each with the rule that produced it. The first
    rule to produce a spelling keeps it, in ``BASIS_ORDER``."""
    out: dict[str, str] = {name: "same_product_name"}
    out.setdefault(_sep(name), "separator_variant")
    first = re.split(r"[_\-. ]", vendor)[0] if vendor else ""
    for base in (name, _sep(name)):
        if len(first) >= 2 and base.startswith(first) and len(base) > len(first) + 1 and base[len(first)] in "_-":
            out.setdefault(base[len(first) + 1:], "vendor_prefix_removed")
    for key in list(out):
        stripped = _VERSION_TAIL.sub("", key)
        if stripped and stripped != key and len(stripped) >= 2:
            out.setdefault(stripped, "version_suffix_removed")
    return out


def suggest_aliases(conn: Connection, max_names: int = MAX_NAMES) -> dict[str, Any]:
    comps = rows(conn, """SELECT vendor, product, name, cpe, count(*) AS n FROM software_components
                          WHERE removed_at IS NULL GROUP BY 1, 2, 3, 4 ORDER BY 1, 2, 3, 4 LIMIT :n""", n=max_names + 1)
    truncated = len(comps) > max_names
    aliased = {(a["match_vendor"], a["match_product"]) for a in rows(conn, "SELECT match_vendor, match_product FROM product_aliases")}
    # (inventory vendor, inventory name) -> number of components; names an alias could not hold are skipped.
    names: dict[tuple[str, str], int] = {}
    for c in comps[:max_names]:
        vendor, product, _ = component_identity(c)
        name = normalize_alias_token(product or c.get("name"))
        vendor = normalize_alias_token(vendor) if vendor else ""
        if name is None or vendor is None:
            continue
        if (vendor, name) in aliased or ("", name) in aliased:
            continue
        names[(vendor, name)] = names.get((vendor, name), 0) + int(c["n"])
    lookups = {k: variants(k[0] or None, k[1]) for k in names}
    keys = sorted({v for found in lookups.values() for v in found})
    known: dict[str, list[dict[str, Any]]] = {}
    if keys:
        for r in rows(conn, """
            SELECT p.product, replace(lower(btrim(e->>'vendor')), ' ', '_') AS vendor, count(DISTINCT v.id) AS advisories
            FROM vulnerability_products p JOIN vulnerabilities v ON v.id = p.vulnerability_id
            CROSS JOIN LATERAL jsonb_array_elements(v.affected) e
            WHERE p.product = ANY(:keys) AND e->>'purl' IS NULL AND btrim(coalesce(e->>'vendor', '')) <> ''
              AND replace(lower(btrim(e->>'product')), ' ', '_') = p.product
            GROUP BY 1, 2 ORDER BY 1, 3 DESC, 2""", keys=keys):
            known.setdefault(r["product"], []).append(r)
    items: list[dict[str, Any]] = []
    for (vendor, name), count in sorted(names.items()):
        seen: set[tuple[str, str]] = set()
        found = lookups[(vendor, name)]
        for key in sorted(found, key=lambda k: (BASIS_ORDER.index(found[k]), k)):
            for ref in known.get(key, []):
                pair = (ref["vendor"], key)
                if pair in seen or pair == (vendor, name):   # already that identity: nothing to state
                    continue
                if normalize_alias_token(ref["vendor"]) is None or normalize_alias_token(key) is None:
                    continue
                seen.add(pair)
                items.append({"match_vendor": vendor or None, "match_product": name, "cpe_vendor": ref["vendor"],
                              "cpe_product": key, "basis": found[key], "components": count,
                              "advisories_loaded": int(ref["advisories"])})
        for it in items[len(items) - len(seen):]:
            it["ambiguous"] = len(seen) > 1
    return {"suggester_version": SUGGESTER_VERSION, "items": items[:MAX_SUGGESTIONS],
            "truncated": truncated or len(items) > MAX_SUGGESTIONS, "names_considered": len(names), "note": NOTE}
