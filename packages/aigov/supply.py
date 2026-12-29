"""AI supply chain records and the vendor view. Metadata only.

A component's digest, licence and training provenance are what the importer states: ``digest_basis`` is always
``declared``, never verified, because no artifact is held and no model file or package is opened or run. An
approval is pinned to one version and one digest; when the recorded digest differs, the approval no longer
matches. That is derived on read, never stored.
"""
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import Connection

from packages.aigov.contracts import ComponentApproval, ComponentImport
from packages.aigov.service import AiError
from packages.core.audit import audit
from packages.core.db import execute, jdump, one, rows
from packages.core.outbox import enqueue_projection

EVALUATION_STALE = timedelta(days=180)


def import_components(conn: Connection, tenant_id: str, actor_id: str | None, data: ComponentImport) -> dict[str, Any]:
    linked = 0
    for c in data.components:
        if c.sbom_bom_ref and one(conn, "SELECT 1 AS x FROM software_components WHERE provenance->>'bom_ref' = :b LIMIT 1", b=c.sbom_bom_ref):
            linked += 1
        execute(conn, """INSERT INTO ai_components (tenant_id, external_id, comp_version, kind, name, supplier, digest_sha256, license,
                           training_provenance, evaluated_at, depends_on, used_by_agents, sbom_bom_ref, imported_by, data_label)
                         VALUES (:t, :e, :v, :k, :n, :s, :d, :li, :tp, :ev, CAST(:dep AS jsonb), CAST(:u AS jsonb), :b, :by, :l)
                         ON CONFLICT (tenant_id, external_id, comp_version) DO UPDATE SET kind = EXCLUDED.kind, name = EXCLUDED.name,
                           supplier = EXCLUDED.supplier, digest_sha256 = EXCLUDED.digest_sha256, license = EXCLUDED.license,
                           training_provenance = EXCLUDED.training_provenance, evaluated_at = EXCLUDED.evaluated_at,
                           depends_on = EXCLUDED.depends_on, used_by_agents = EXCLUDED.used_by_agents, sbom_bom_ref = EXCLUDED.sbom_bom_ref,
                           imported_by = EXCLUDED.imported_by, data_label = EXCLUDED.data_label, updated_at = now(),
                           version = ai_components.version + 1""",
                t=tenant_id, e=c.external_id, v=c.comp_version, k=c.kind, n=c.name, s=c.supplier, d=c.digest_sha256, li=c.license,
                tp=c.training_provenance, ev=c.evaluated_at, dep=jdump(sorted(set(c.depends_on))), u=jdump(sorted(set(c.used_by_agents))),
                b=c.sbom_bom_ref, by=actor_id, l=data.data_label)
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="ai.components.import", object_type="ai_component",
          reason=f"{len(data.components)} component versions")
    if data.components:
        enqueue_projection(conn, tenant_id)     # components belong to the tenant as a whole: whole-tenant run
    return {"components": len(data.components), "linked_to_sbom_components": linked}


def decide_approval(conn: Connection, tenant_id: str, actor_id: str, component_id: str, b: ComponentApproval) -> dict[str, Any]:
    c = one(conn, "SELECT * FROM ai_components WHERE id::text = :i FOR UPDATE", i=component_id)
    if c is None:
        raise AiError(404, "not_found", "Component not found.")
    if b.decision == "approve":
        if c["imported_by"] is not None and str(c["imported_by"]) == str(actor_id):
            raise AiError(403, "self_review", "The person who recorded a component version cannot approve it.")
        if c["digest_sha256"] is None or c["digest_sha256"] != b.digest_sha256:
            raise AiError(409, "digest_mismatch", "The digest you are approving is not the digest on record for this version.")
    done = one(conn, """UPDATE ai_components SET approval_state = :s, approved_digest = CASE WHEN :s = 'approved' THEN :d ELSE approved_digest END,
                          approved_by = :u, approved_at = now(), updated_at = now(), version = version + 1
                        WHERE id = :i AND version = :v RETURNING id, approval_state, approved_digest, version""",
               s="approved" if b.decision == "approve" else "revoked", d=b.digest_sha256, u=actor_id, i=c["id"], v=b.expected_version)
    if done is None:
        raise AiError(409, "conflict", "The component changed since it was read.")
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action=f"ai.component.{b.decision}", object_type="ai_component", object_id=str(c["id"]),
          reason=f"{c['external_id']} {c['comp_version']} pinned to the stated digest" if b.decision == "approve" else "approval revoked")
    enqueue_projection(conn, tenant_id)         # the graph carries the approval state
    return done


def _derive(c: dict[str, Any], now: datetime, agents: set[str]) -> dict[str, Any]:
    matches = c["approval_state"] == "approved" and c["digest_sha256"] is not None and c["digest_sha256"] == c["approved_digest"]
    flags = []
    if c["approval_state"] == "approved" and not matches:
        flags.append("digest_changed_since_approval")
    if c["approval_state"] != "approved":
        flags.append("not_approved")
    if c["digest_sha256"] is None:
        flags.append("no_digest_stated")
    if c["license"] is None:
        flags.append("license_missing")
    # For a vector index the same field states what it was built from.
    if c["kind"] in ("model", "embedding", "dataset", "vector_index") and c["training_provenance"] is None:
        flags.append("training_provenance_unknown")
    if c["kind"] in ("model", "prompt_template", "embedding"):
        if c["evaluated_at"] is None:
            flags.append("no_evaluation_on_record")
        elif now - c["evaluated_at"] > EVALUATION_STALE:
            flags.append("evaluation_stale")
    return {**c, "digest_basis": "declared", "approval_matches_digest": matches, "flags": flags,
            "training_provenance": c["training_provenance"] or "unknown",
            "affected_agents": sorted(a for a in c["used_by_agents"] if a in agents),
            "agents_not_in_inventory": sorted(a for a in c["used_by_agents"] if a not in agents)}


def view(conn: Connection, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    comps = rows(conn, "SELECT * FROM ai_components ORDER BY external_id, created_at, comp_version LIMIT 2000")
    # Only the agents the components name are looked up: reading "the first 5,000 agents" made agents beyond them look
    # absent from the inventory in a larger tenant.
    used = sorted({a for c in comps for a in c["used_by_agents"]})
    agents = {a["external_id"] for a in rows(conn, "SELECT external_id FROM ai_agents WHERE external_id = ANY(:r)", r=used)} if used else set()
    refs = [c["sbom_bom_ref"] for c in comps if c["sbom_bom_ref"]]
    in_sbom = {r["ref"] for r in rows(conn, """SELECT DISTINCT provenance->>'bom_ref' AS ref FROM software_components
                                               WHERE provenance->>'bom_ref' = ANY(:r) LIMIT 2000""", r=refs)} if refs else set()
    items = [{**_derive(c, now, agents), "sbom_component_on_record": c["sbom_bom_ref"] in in_sbom if c["sbom_bom_ref"] else None} for c in comps]
    changes = []
    for prev, cur in zip(items, items[1:], strict=False):
        if prev["external_id"] != cur["external_id"]:
            continue
        a, b = set(prev["depends_on"]), set(cur["depends_on"])
        changes.append({"external_id": cur["external_id"], "from": prev["comp_version"], "to": cur["comp_version"],
                        "dependencies_added": sorted(b - a), "dependencies_removed": sorted(a - b),
                        "digest_changed": prev["digest_sha256"] != cur["digest_sha256"], "license_changed": prev["license"] != cur["license"],
                        "new_version_approved": cur["approval_matches_digest"]})
    return {"items": items, "changes": changes, "evaluation_stale_after_days": EVALUATION_STALE.days,
            "note": "Digests, licences and provenance are the importer's statements; nothing here was verified against an artifact. "
                    "An approval covers one version and one digest only."}


VENDOR_AGENTS = 5_000       # agents read for the comparison
VENDOR_REPORTED = 2_000     # (agent, provider) pairs read from the window
VENDOR_SHOWN = 200          # entries of each list in one answer unless the caller asks for more


def vendors(conn: Connection, hours: int = 168, now: datetime | None = None, limit: int = VENDOR_SHOWN) -> dict[str, Any]:
    """Approved inventory against what collectors reported. Four lists that are never merged: approved deployments,
    observed usage that matches one, usage that does not match, and deployments nobody reported on."""
    now = now or datetime.now(UTC)
    start = now - timedelta(hours=min(max(1, hours), 24 * 30))
    # One more row than the cap is read, so that a cut is known and said instead of being a silent end of the list.
    agents = rows(conn, """SELECT external_id, model_provider, model_name, status, approval_state, last_seen_at FROM ai_agents
                           ORDER BY external_id LIMIT :n""", n=VENDOR_AGENTS + 1)
    agents_cut, agents = len(agents) > VENDOR_AGENTS, agents[:VENDOR_AGENTS]
    reg = {a["external_id"]: a for a in agents}
    seen = rows(conn, """SELECT agent_ref, body->>'provider_ref' AS provider, count(*) AS events, max(occurred_at) AS last_at FROM ai_events
                         WHERE occurred_at >= :a AND occurred_at < :b AND body ? 'provider_ref' GROUP BY 1, 2 ORDER BY 1, 2 LIMIT :n""",
                a=start, b=now, n=VENDOR_REPORTED + 1)
    seen_cut, seen = len(seen) > VENDOR_REPORTED, seen[:VENDOR_REPORTED]
    observed, suspected = [], []
    for s in seen:
        a = reg.get(s["agent_ref"])
        if a is None:
            suspected.append({**s, "match": "workload_not_in_inventory", "text": "Usage reported for a workload that is not in the AI inventory."})
        elif a["model_provider"] is None:
            suspected.append({**s, "match": "no_provider_registered", "text": "The agent has no registered provider to compare with."})
        elif a["model_provider"] != s["provider"]:
            suspected.append({**s, "match": "provider_differs", "registered": a["model_provider"],
                              "text": f"Reported provider differs from the registered one ({a['model_provider']})."})
        else:
            observed.append({**s, "match": "exact_name"})
    reported = {s["agent_ref"] for s in seen}
    approved = [a for a in agents if a["status"] == "active" and a["approval_state"] == "approved"]
    missing = [{"agent_ref": a["external_id"], "text": "No collector reported provider usage for this agent in the window."}
               for a in approved if a["external_id"] not in reported]
    lists = {"approved_deployments": approved, "observed_matching": observed, "suspected": suspected, "missing_coverage": missing}
    limit = max(1, min(limit, VENDOR_AGENTS))
    return {"window": {"from": start, "to": now}, **{k: v[:limit] for k, v in lists.items()},
            # How many entries each list has, so a cut list is never read as the whole. With a read cut short, the
            # totals are of what was read and the comparison is not complete: an agent beyond the cut can look unreported.
            "totals": {k: len(v) for k, v in lists.items()}, "shown_limit": limit,
            "complete": None if agents_cut or seen_cut else all(len(v) <= limit for v in lists.values()),
            "read_limits": {"agents": VENDOR_AGENTS, "agents_reached": agents_cut,
                            "reported_pairs": VENDOR_REPORTED, "reported_pairs_reached": seen_cut},
            "note": "Only what configured collectors reported. A provider or tool nobody reports on does not appear here: "
                    "this is not a discovery of all AI use. A match is by exact provider name only."}
