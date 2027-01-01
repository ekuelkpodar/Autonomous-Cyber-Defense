"""Component drift against an approved baseline (capability 025).

A baseline is the list of software components the inventory states for an asset at the moment a person approves it.
Drift is what the inventory states now compared with the newest baseline: components added, removed, or at another
version. It is derived on each read and never stored.

This compares two statements of the inventory. No device is contacted or managed, configuration settings are not
modelled, and drift is a difference, not a finding: an approved update shows as drift until a new baseline is approved.
"""
from typing import Any

from sqlalchemy.engine import Connection

from packages.core.audit import audit
from packages.core.db import jdump, one, rows

BASELINE_VERSION = "component-baseline-1.0"
ASSET_CAP = 500
COMPONENTS_PER_ASSET = 5_000
SHOWN = 50

CAUTION = ("Drift is a difference between what the inventory states now and what a person approved earlier. It is not a finding, no "
           "device is contacted, and configuration settings are not compared.")

_ASSETS = """SELECT a.id::text AS id, a.external_id, a.name FROM assets a
             WHERE EXISTS (SELECT 1 FROM software_components c WHERE c.asset_id = a.id AND c.removed_at IS NULL)
                OR EXISTS (SELECT 1 FROM asset_baselines b WHERE b.asset_id = a.id)
             ORDER BY a.external_id LIMIT :n"""
_NOW = """SELECT name, vendor, product, component_version AS version FROM software_components
          WHERE asset_id = CAST(:a AS uuid) AND removed_at IS NULL ORDER BY name, vendor, product LIMIT :n"""
_BASE = """SELECT id::text AS id, components, component_count, created_at, approved_by::text AS approved_by, note FROM asset_baselines
           WHERE asset_id = CAST(:a AS uuid) ORDER BY created_at DESC, id LIMIT 1"""


class BaselineError(Exception):
    def __init__(self, code: str, message: str, status: int = 409):
        self.code, self.message, self.status = code, message, status


def _key(c: dict[str, Any]) -> str:
    return " / ".join(x for x in (c.get("vendor"), c.get("product"), c["name"]) if x)


def _current(conn: Connection, asset_id: str) -> list[dict[str, Any]] | None:
    found = rows(conn, _NOW, a=asset_id, n=COMPONENTS_PER_ASSET + 1)
    return None if len(found) > COMPONENTS_PER_ASSET else found


def compare(baseline: list[dict[str, Any]], now: list[dict[str, Any]]) -> dict[str, Any]:
    was, cur = {_key(c): c.get("version") for c in baseline}, {_key(c): c.get("version") for c in now}
    added = sorted(k for k in cur if k not in was)
    removed = sorted(k for k in was if k not in cur)
    changed = sorted(k for k in cur if k in was and cur[k] != was[k])
    return {"added": [{"component": k, "version": cur[k]} for k in added[:SHOWN]],
            "removed": [{"component": k, "version": was[k]} for k in removed[:SHOWN]],
            "version_changed": [{"component": k, "baseline": was[k], "now": cur[k]} for k in changed[:SHOWN]],
            "counts": {"added": len(added), "removed": len(removed), "version_changed": len(changed)}, "shown_per_list": SHOWN}


def drift(conn: Connection) -> dict[str, Any]:
    base = {"baseline_version": BASELINE_VERSION, "caution": CAUTION,
            "read_limits": {"assets": ASSET_CAP, "components_per_asset": COMPONENTS_PER_ASSET}}
    assets = rows(conn, _ASSETS, n=ASSET_CAP + 1)
    if len(assets) > ASSET_CAP:
        return {**base, "complete": None, "items": [], "reason": f"More than {ASSET_CAP} assets with components; nothing is judged on a part."}
    items = []
    for a in assets:
        b, now = one(conn, _BASE, a=a["id"]), _current(conn, a["id"])
        item: dict[str, Any] = {"asset": a, "components_now": None if now is None else len(now), "differences": None,
                                "baseline": None if b is None else {"id": b["id"], "approved_at": b["created_at"], "approved_by": b["approved_by"],
                                                                    "components": b["component_count"], "note": b["note"]}}
        if now is None:
            item["state"] = "not_compared"
            item["reason"] = f"More than {COMPONENTS_PER_ASSET} components."
        elif b is None:
            item["state"] = "no_baseline"
        else:
            d = compare(b["components"], now)
            item["differences"] = d
            item["state"] = "drifted" if any(d["counts"].values()) else "matches_baseline"
        items.append(item)
    states = ("drifted", "no_baseline", "not_compared", "matches_baseline")
    items.sort(key=lambda i: (states.index(i["state"]), i["asset"]["external_id"]))
    return {**base, "complete": True, "items": items,
            "totals": {"assets": len(items), **{s: sum(1 for i in items if i["state"] == s) for s in states}}}


def approve(conn: Connection, tenant_id: str, actor_id: str, asset_id: str, note: str | None, request_id: str | None) -> dict[str, Any]:
    """Record the asset's current component list as its baseline. A person's approval; nothing else changes."""
    now = _current(conn, asset_id)
    if now is None:
        raise BaselineError("too_many_components", f"The asset has more than {COMPONENTS_PER_ASSET} components; no baseline was recorded.")
    if not now:
        raise BaselineError("no_components", "The inventory states no component for this asset; there is nothing to approve.")
    row = one(conn, """INSERT INTO asset_baselines (tenant_id, asset_id, components, component_count, note, approved_by)
                       VALUES (:t, CAST(:a AS uuid), CAST(:c AS jsonb), :n, :note, :by)
                       RETURNING id::text AS id, asset_id::text AS asset_id, component_count, created_at""",
              t=tenant_id, a=asset_id, c=jdump(now), n=len(now), note=note, by=actor_id) or {}
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="baseline.approved", object_type="asset_baseline", object_id=row["id"],
          correlation_id=request_id)
    return row
