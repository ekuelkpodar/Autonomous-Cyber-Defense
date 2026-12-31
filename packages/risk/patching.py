"""Patch review queue (capability 037): open findings grouped by the software they are on, and a drafted internal review.

The queue is read-only and derived on each read. A draft is an ordinary action plan of the registered internal type
``open_patch_review``, created through the plan service by the person who asks: it goes through the same policy check,
simulation and second-person review as any plan, and like every plan it records a task and changes nothing outside the
platform. Nothing here patches, schedules or contacts anything, and no job drafts a review by itself.
"""
import hashlib
from typing import Any

from sqlalchemy.engine import Connection

from packages.core.db import rows
from packages.domain.contracts import PlanCreate
from packages.workflows import plans

PATCH_QUEUE_VERSION = "patch-review-1.0"
FINDING_CAP = 20_000        # open findings read for one queue; above it no queue is built
PLAN_ASSETS = 50            # a plan names at most this many assets
LISTED = 20                 # vulnerabilities and services named per item; the totals are always given

_OPEN = """
SELECT f.asset_id::text AS asset_id, a.external_id AS asset, a.criticality, a.internet_exposed,
       c.name, c.vendor, c.product, c.component_version AS version, c.purl,
       v.external_id AS vulnerability, v.kev_listed, v.kev_due_date,
       (SELECT r.score FROM risk_assessments r WHERE r.finding_id = f.id ORDER BY r.computed_at DESC, r.id LIMIT 1) AS score
FROM vulnerability_findings f
JOIN assets a ON a.id = f.asset_id
JOIN software_components c ON c.id = f.component_id
JOIN vulnerabilities v ON v.id = f.vulnerability_id
WHERE f.status = 'open' ORDER BY f.id LIMIT :n"""
_SERVICES = """SELECT s.asset_id::text AS asset_id, b.name FROM asset_services s JOIN business_services b ON b.id = s.service_id
               WHERE s.asset_id = ANY(CAST(:a AS uuid[])) ORDER BY b.name"""
_REVIEWS = """SELECT id::text AS id, state, target_asset_ids FROM action_plans
              WHERE action_type = 'open_patch_review' AND state IN ('DRAFT', 'VALIDATED', 'SIMULATED', 'REVIEW_REQUIRED', 'APPROVED')
              ORDER BY created_at DESC LIMIT 500"""

CAUTION = ("Open findings are version matches on the inventory as imported. The order is a sort for reading (known-exploited first, "
           "then the highest heuristic score, then the number of assets), not a schedule and not a statement of urgency for this "
           "organisation. A drafted review records a task inside this platform; it patches nothing.")


def _label(f: dict[str, Any]) -> str:
    named = " ".join(x for x in (f["vendor"], f["product"]) if x) or f["name"]
    return f"{named} {f['version'] or '(no version)'}"


def _key(f: dict[str, Any]) -> str:
    """One item per software identity and version, whatever assets it is on."""
    ident = f["purl"] or "|".join(str(f[k] or "") for k in ("vendor", "product", "name"))
    return hashlib.sha256(f"{PATCH_QUEUE_VERSION}\n{ident}\n{f['version'] or ''}".encode()).hexdigest()


def queue(conn: Connection) -> dict[str, Any]:
    base = {"queue_version": PATCH_QUEUE_VERSION, "caution": CAUTION, "read_limits": {"open_findings": FINDING_CAP}}
    found = rows(conn, _OPEN, n=FINDING_CAP + 1)
    if len(found) > FINDING_CAP:
        return {**base, "complete": None, "items": [], "reason": f"More than {FINDING_CAP} open findings; no queue was built from a part of them."}
    groups: dict[str, list[dict[str, Any]]] = {}
    for f in found:
        groups.setdefault(_key(f), []).append(f)
    asset_ids = sorted({f["asset_id"] for f in found})
    services: dict[str, list[str]] = {}
    for r in rows(conn, _SERVICES, a=asset_ids) if asset_ids else []:
        services.setdefault(r["asset_id"], []).append(r["name"])
    reviews = rows(conn, _REVIEWS)
    items = []
    for key, fs in groups.items():
        assets: dict[str, dict[str, Any]] = {}
        for f in fs:
            assets[f["asset_id"]] = {"id": f["asset_id"], "external_id": f["asset"], "criticality": f["criticality"],
                                     "internet_exposed": bool(f["internet_exposed"])}
        # The order in which assets go into a draft when there are more than a plan can name.
        ordered = sorted(assets.values(), key=lambda a: (not a["internet_exposed"], -(a["criticality"] or 0), a["external_id"], a["id"]))
        vulns = sorted({(f["vulnerability"], bool(f["kev_listed"])) for f in fs}, key=lambda v: (not v[1], v[0]))
        scored = [float(f["score"]) for f in fs if f["score"] is not None]
        due = sorted(f["kev_due_date"] for f in fs if f["kev_listed"] and f["kev_due_date"])
        named = sorted({n for a in assets for n in services.get(a, [])})
        items.append({
            "key": key, "software": _label(fs[0]), "purl": fs[0]["purl"],
            "assets": {"total": len(ordered), "internet_exposed": sum(1 for a in ordered if a["internet_exposed"]), "listed": ordered[:PLAN_ASSETS]},
            "vulnerabilities": {"total": len(vulns), "kev_listed": sum(1 for v in vulns if v[1]),
                                "listed": [{"id": v[0], "kev_listed": v[1]} for v in vulns[:LISTED]]},
            # The catalog's own field, set for the agencies it binds. Shown as the catalog states it, never as this tenant's deadline.
            "earliest_kev_due_date_in_catalog": due[0].isoformat() if due else None,
            "highest_score": max(scored) if scored else None, "open_findings": len(fs),
            "services_on_these_assets": {"total": len(named), "listed": named[:LISTED]},
            "reviews_already_open": [{"plan_id": p["id"], "state": p["state"]} for p in reviews if set(p["target_asset_ids"]) & set(assets)][:10]})
    items.sort(key=lambda i: (-i["vulnerabilities"]["kev_listed"], -(i["highest_score"] if i["highest_score"] is not None else -1.0),
                              -i["assets"]["total"], i["software"], i["key"]))
    return {**base, "complete": True, "items": items,
            "order": "known-exploited first, then highest heuristic score, then number of assets; a sort for reading, not a schedule"}


class NotInQueue(Exception):
    pass


def draft(conn: Connection, tenant_id: str, actor_id: str, role: str, key: str) -> tuple[dict[str, Any], bool, dict[str, Any]]:
    """Draft the internal review plan for one item of the queue as it is now. Returns (plan, created, item).

    The same item with the same findings and assets drafts the same plan again; a changed item drafts a new one.
    """
    q = queue(conn)
    item = next((i for i in q["items"] if i["key"] == key), None)
    if item is None:
        raise NotInQueue
    targets = [a["id"] for a in item["assets"]["listed"]]
    vulns = [v["id"] for v in item["vulnerabilities"]["listed"]]
    more_assets, more_vulns = item["assets"]["total"] - len(targets), item["vulnerabilities"]["total"] - len(vulns)
    state = hashlib.sha256("\n".join([key, *sorted(targets), *sorted(vulns)]).encode()).hexdigest()[:24]
    body = PlanCreate(
        action_type="open_patch_review", target_asset_ids=targets, idempotency_key=f"patch-review:{key[:32]}:{state}",
        rationale=(f"Drafted from the patch review queue ({PATCH_QUEUE_VERSION}). {item['software']} has {item['open_findings']} open "
                   f"finding(s) on {item['assets']['total']} asset(s): {', '.join(vulns)}"
                   f"{f' and {more_vulns} more' if more_vulns else ''}. {item['vulnerabilities']['kev_listed']} of the vulnerabilities "
                   "are listed as known exploited. A finding is a version match on the imported inventory; whether and when to patch "
                   "is for the review to decide."
                   + (f" {more_assets} further asset(s) are not named in this plan, which holds at most {PLAN_ASSETS}." if more_assets else "")),
        expected_outcome="An internal review task is recorded for the owners of the named assets. Nothing is patched or changed by this plan.",
        rollback_description="Reject or let the plan expire. Nothing outside this platform was changed, so there is nothing to undo.")
    plan, created = plans.create_plan(conn, tenant_id, actor_id, role, body)
    return plan, created, item
