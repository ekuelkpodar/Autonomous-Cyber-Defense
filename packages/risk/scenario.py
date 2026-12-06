"""Directed service-dependency disruption simulation.

Impact propagates only along documented DEPENDS_ON edges, with cycle protection and bounded
depth. This is a what-if over the recorded graph, not a prediction of real cascading failure.
"""
from typing import Any

SCENARIO_MODEL_VERSION = "dependency-propagation-1.0"


def simulate(
    services: dict[str, dict[str, Any]],
    dependencies: list[dict[str, Any]],
    disrupted: list[str],
    max_depth: int = 5,
    honor_redundancy: bool = True,
) -> dict[str, Any]:
    """``dependencies`` items: {service_id, depends_on_id, redundant, confidence, dependency_type}."""
    dependents: dict[str, list[dict[str, Any]]] = {}
    for d in dependencies:
        dependents.setdefault(d["depends_on_id"], []).append(d)

    affected: dict[str, dict[str, Any]] = {}
    for s in disrupted:
        if s in services:
            affected[s] = {"service_id": s, "depth": 0, "impact": "disrupted", "confidence": 1.0, "path": [s]}
    frontier = list(affected)
    truncated = False
    depth = 0
    while frontier:
        depth += 1
        if depth > max_depth:
            truncated = True
            break
        nxt: list[str] = []
        for cur in sorted(frontier):
            for d in sorted(dependents.get(cur, []), key=lambda x: x["service_id"]):
                sid = d["service_id"]
                if sid in affected or sid not in services:
                    continue  # cycle protection: each service is visited once
                degraded = honor_redundancy and bool(d.get("redundant"))
                parent = affected[cur]
                affected[sid] = {
                    "service_id": sid, "depth": depth,
                    "impact": "degraded" if degraded or parent["impact"] == "degraded" else "disrupted",
                    "confidence": round(float(parent["confidence"]) * float(d.get("confidence", 1.0)), 4),
                    "path": parent["path"] + [sid],
                    "via_dependency_type": d.get("dependency_type"),
                }
                nxt.append(sid)
        frontier = nxt

    out = []
    for a in sorted(affected.values(), key=lambda x: (x["depth"], x["service_id"])):
        svc = services[a["service_id"]]
        out.append({**a, "name": svc.get("name"), "criticality": svc.get("criticality"),
                    "path_names": [services[p].get("name") for p in a["path"]]})
    return {
        "model_version": SCENARIO_MODEL_VERSION,
        "honor_redundancy": honor_redundancy,
        "affected": out,
        "disrupted_count": sum(1 for a in out if a["impact"] == "disrupted"),
        "degraded_count": sum(1 for a in out if a["impact"] == "degraded"),
        "truncated_at_max_depth": truncated,
        "assumptions": [
            "Only documented dependencies are considered; undocumented dependencies are invisible.",
            "A redundant dependency degrades rather than disrupts the dependent service.",
            "Confidence is the product of documented edge confidences along the first path found.",
        ],
    }
