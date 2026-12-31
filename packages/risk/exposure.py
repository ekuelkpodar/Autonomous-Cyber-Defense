"""Exposure per business service, and what an incident could reach: both derived on each read, neither stored.

Capabilities 038 (exposure management) and 074 (breach impact assessment). Everything here is read from PostgreSQL on the
tenant connection with constant queries, over the same declared dependency network the structural measures use. Two limits
shape every answer and are repeated in it:

* a dependency is what the tenant declared in its inventory; none is observed, so "rests on" and "could be affected" say
  what the declarations imply and nothing about traffic or compromise;
* an alert is a rule's output and a finding is a version match. Neither confirms that an asset was compromised, and no
  amount of data, number of records or cost is estimated anywhere in this module.

Nothing here feeds a score, an alert or a plan.
"""
from typing import Any

import networkx as nx
from sqlalchemy.engine import Connection

from packages.core.db import rows
from packages.network_science import snapshot

EXPOSURE_VERSION = "exposure-1.0"
FINDING_CAP = 20_000        # open and candidate findings read for one summary; above it nothing is summarised
ALERT_CAP = 500             # alerts of one incident read for its reach

# A finding's latest assessment, whatever model wrote it. The score is the platform's heuristic, not a probability.
_FINDINGS = """
SELECT f.asset_id::text AS asset_id, f.status, v.kev_listed, v.external_id,
       (SELECT r.score FROM risk_assessments r WHERE r.finding_id = f.id ORDER BY r.computed_at DESC, r.id LIMIT 1) AS score
FROM vulnerability_findings f JOIN vulnerabilities v ON v.id = f.vulnerability_id
WHERE f.asset_id = ANY(CAST(:a AS uuid[])) AND f.status IN ('open', 'candidate')
ORDER BY f.id LIMIT :n"""
_EXPOSED = "SELECT id::text AS id FROM assets WHERE id = ANY(CAST(:a AS uuid[])) AND internet_exposed"
_UNLINKED_OPEN = """SELECT count(*) AS n FROM (SELECT 1 FROM vulnerability_findings f
                    WHERE f.status = 'open' AND f.asset_id NOT IN (SELECT asset_id FROM asset_services) LIMIT :n) x"""
_INCIDENT_ALERTS = """
SELECT a.id::text AS id, a.asset_id::text AS asset_id, a.severity, a.status, a.rule_id
FROM incident_alerts ia JOIN alerts a ON a.id = ia.alert_id
WHERE ia.incident_id = CAST(:i AS uuid) ORDER BY a.id LIMIT :n"""
_NAMED_ASSETS = ("SELECT id::text AS id, external_id, name, criticality, safety_class FROM assets "
                 "WHERE id = ANY(CAST(:a AS uuid[])) ORDER BY external_id")
_OBJECTIVES = "SELECT id::text AS id, rto_minutes, rpo_minutes, owner FROM business_services WHERE id = ANY(CAST(:s AS uuid[]))"

DEFINITIONS = {
    "open": "a component version matched an advisory's affected range",
    "candidate": "the version could not be compared with the range; not counted as exposure, listed so that it is not lost",
    "direct": "on an asset the service itself declares as supporting it",
    "through_dependencies": "on an asset that supports a service this one declares, directly or through others, that it depends on",
    "highest_score": "the highest latest heuristic score among the open findings; not a probability and not comparable across model versions",
}
CAUTION = ("Built from declared dependencies and version matches. A dependency is the tenant's statement, not an observation; "
           "a finding says a version is in an affected range, not that it can be reached or was used.")
REACH_CAUTION = ("What the declared dependencies imply could be affected if the named assets were unavailable or not trustworthy. "
                 "An alert does not confirm that an asset was compromised, a declared dependency is not an observed one, and no "
                 "amount of data, number of records or cost is estimated.")


def _ref(snap: snapshot.Snapshot, node: str) -> dict[str, Any]:
    n = snap.nodes[node]
    return {"id": node, "external_id": n["external_id"], "name": n["name"], "criticality": n["criticality"]}


def _rests_on(snap: snapshot.Snapshot, g: nx.DiGraph) -> dict[str, tuple[set[str], set[str]]]:
    """For each service: the assets that support it directly, and those it reaches only through declared dependencies."""
    out = {}
    for s in sorted(n for n, d in snap.nodes.items() if d["kind"] == "service"):
        direct = {v for v in g.successors(s) if snap.nodes[v]["kind"] == "asset"}
        out[s] = (direct, {v for v in nx.descendants(g, s) if snap.nodes[v]["kind"] == "asset"} - direct)
    return out


def _tally(found: list[dict[str, Any]], exposed: set[str]) -> dict[str, Any]:
    opened = [f for f in found if f["status"] == "open"]
    scored = [(float(f["score"]), f["external_id"]) for f in opened if f["score"] is not None]
    top = max(scored, default=None)
    assets = {f["asset_id"] for f in opened}
    return {"open": len(opened), "candidate": len(found) - len(opened), "kev_listed_open": sum(1 for f in opened if f["kev_listed"]),
            "assets_with_open": len(assets), "internet_exposed_assets_with_open": len(assets & exposed),
            "highest_score": None if top is None else {"value": top[0], "vulnerability": top[1]},
            "open_without_score": len(opened) - len(scored)}


def service_exposure(conn: Connection) -> dict[str, Any]:
    """Open findings summed up per business service. Raises ``SnapshotTooLarge``; above ``FINDING_CAP`` summarises nothing."""
    snap = snapshot.load(conn)
    g = snap.graph()
    per_service = _rests_on(snap, g)
    asset_ids = sorted(n for n, d in snap.nodes.items() if d["kind"] == "asset")
    base = {"exposure_version": EXPOSURE_VERSION, "snapshot": {"sha256": snap.sha256(), "version": snapshot.SNAPSHOT_VERSION},
            "definitions": DEFINITIONS, "caution": CAUTION, "read_limits": {"findings": FINDING_CAP}}
    found = rows(conn, _FINDINGS, a=asset_ids, n=FINDING_CAP + 1) if asset_ids else []
    if len(found) > FINDING_CAP:
        # Part of the findings would give every service a number that looks complete and is not.
        return {**base, "complete": None, "services": [],
                "reason": f"More than {FINDING_CAP} open or candidate findings on assets that support a service; nothing was summarised."}
    exposed = {r["id"] for r in rows(conn, _EXPOSED, a=asset_ids)} if asset_ids else set()
    by_asset: dict[str, list[dict[str, Any]]] = {}
    for f in found:
        by_asset.setdefault(f["asset_id"], []).append(f)
    services = []
    for s, (direct, through) in per_service.items():
        own = _tally([f for a in sorted(direct) for f in by_asset.get(a, [])], exposed)
        inherited = _tally([f for a in sorted(through) for f in by_asset.get(a, [])], exposed)
        services.append({"service": _ref(snap, s), "assets": {"direct": len(direct), "through_dependencies": len(through)},
                         "direct": own, "through_dependencies": inherited})
    # A fixed, stated order so that two reads can be compared; it is a sort, not a ranking of risk.
    services.sort(key=lambda r: (-r["direct"]["kev_listed_open"] - r["through_dependencies"]["kev_listed_open"],
                                 -r["direct"]["open"] - r["through_dependencies"]["open"], r["service"]["name"], r["service"]["id"]))
    unlinked_open = int(rows(conn, _UNLINKED_OPEN, n=FINDING_CAP + 1)[0]["n"]) if snap.unlinked_assets else 0
    return {**base, "complete": True, "services": services,
            "order": "known-exploited open findings, then open findings, then name; a sort for reading, not a ranking of risk",
            "not_in_any_service": {"assets": snap.unlinked_assets,
                                   "open_findings": unlinked_open if unlinked_open <= FINDING_CAP else None,
                                   "note": "Assets no service declares are in no row above; their findings are counted here only."}}


def incident_reach(conn: Connection, incident: dict[str, Any]) -> dict[str, Any]:
    """The services that declare, directly or through others, that they rest on an asset one of the incident's alerts names.

    Raises ``SnapshotTooLarge``. Derived from what is stored now; a later alert or a changed inventory changes the answer.
    """
    base = {"exposure_version": EXPOSURE_VERSION, "incident": {"id": str(incident["id"]), "status": incident["status"]},
            "caution": REACH_CAUTION, "read_limits": {"alerts": ALERT_CAP}}
    alerts = rows(conn, _INCIDENT_ALERTS, i=str(incident["id"]), n=ALERT_CAP + 1)
    if len(alerts) > ALERT_CAP:
        return {**base, "complete": None, "services": [], "named_assets": [],
                "reason": f"The incident holds more than {ALERT_CAP} alerts; its reach was not worked out from a part of them."}
    snap = snapshot.load(conn)
    g = snap.graph()
    firm = nx.DiGraph((u, v) for u, v, d in g.edges(data=True) if not d.get("redundant"))    # without dependencies that have a declared fallback
    named_ids = sorted({a["asset_id"] for a in alerts if a["asset_id"]})
    named = rows(conn, _NAMED_ASSETS, a=named_ids) if named_ids else []
    reach: dict[str, dict[str, Any]] = {}
    for asset in named:
        if asset["id"] not in g:
            continue
        steps = nx.single_source_shortest_path_length(g.reverse(copy=False), asset["id"])
        firmly = nx.ancestors(firm, asset["id"]) if asset["id"] in firm else set()
        for node, n in steps.items():
            if snap.nodes[node]["kind"] != "service":
                continue
            r = reach.setdefault(node, {"service": _ref(snap, node), "rests_on": [], "fewest_steps": n, "without_declared_fallback": False})
            r["rests_on"].append(asset["external_id"])
            r["fewest_steps"] = min(r["fewest_steps"], n)
            r["without_declared_fallback"] = r["without_declared_fallback"] or node in firmly
    objectives = {o["id"]: o for o in rows(conn, _OBJECTIVES, s=sorted(reach))} if reach else {}
    services = []
    for node in sorted(reach, key=lambda k: (reach[k]["fewest_steps"], reach[k]["service"]["name"], k)):
        o = objectives.get(node, {})
        services.append({**reach[node], "rests_on": sorted(reach[node]["rests_on"]),
                         "stated_objectives": {"rto_minutes": o.get("rto_minutes"), "rpo_minutes": o.get("rpo_minutes")}, "owner": o.get("owner")})
    outside = [a["external_id"] for a in named if a["id"] not in g]
    return {**base, "complete": True,
            "named_assets": [{"id": a["id"], "external_id": a["external_id"], "name": a["name"], "criticality": a["criticality"],
                              "safety_class": a["safety_class"], "alerts": sum(1 for x in alerts if x["asset_id"] == a["id"])} for a in named],
            "services": services,
            "wording": "could be affected: a service is listed because of what the inventory declares, not because anything was seen on it",
            "uncertainty": {
                "alerts": len(alerts),
                "alerts_naming_no_asset": sum(1 for a in alerts if not a["asset_id"]),
                "named_assets_no_service_declares": outside,
                "services_without_stated_objectives": sum(1 for s in services if s["stated_objectives"]["rto_minutes"] is None
                                                          and s["stated_objectives"]["rpo_minutes"] is None),
                "services_reached_only_through_a_declared_fallback": sum(1 for s in services if not s["without_declared_fallback"]),
                "not_known": ["whether any named asset was compromised", "whether a declared dependency carries traffic",
                              "dependencies nobody declared", "what data, if any, was read or changed", "any cost"],
                "snapshot": {"sha256": snap.sha256(), "version": snapshot.SNAPSHOT_VERSION}}}
