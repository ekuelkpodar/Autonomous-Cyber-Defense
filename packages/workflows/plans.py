"""Plan -> validate -> simulate -> review -> verify-simulation workflow.

Nothing here performs an external action. "APPROVED" approves the *simulation review*; the
terminal success state is VERIFIED_SIMULATION, never "executed".
"""
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import Connection

from packages.core import telemetry
from packages.core.audit import audit
from packages.core.db import execute, jdump, one, plain, rows, scalar
from packages.core.hashing import sha256_json
from packages.core.outbox import enqueue_projection
from packages.domain.contracts import PlanCreate, PlanReview
from packages.domain.states import assert_transition
from packages.policy.engine import POLICY_VERSION, Decision, authorize, evaluate_plan
from packages.policy.registry import ACTIONS, REGISTRY_VERSION
from packages.risk.scenario import simulate

# Action types whose simulation follows the service dependencies of the targets, and how to read the result.
SERVICE_IMPACT = {
    "recommend_isolation_review": "Services that would be affected IF the targets were isolated.",
    "pause_agent_workflow_review": "Services that would be affected IF the agent's workload were paused. Nothing is paused.",
}
JSON_FIELDS = ("simulation_summary", "policy_decision", "approval_requirements")
TERMINAL = {"VERIFIED_SIMULATION", "REJECTED", "INVALID", "EXPIRED", "DENIED", "FAILED", "CANCELLED"}


class PlanError(Exception):
    def __init__(self, code: str, message: str, status: int = 409):
        super().__init__(message)
        self.code, self.message, self.status = code, message, status


def scope_hash(tenant_id: str, action_type: str, target_ids: list[str]) -> str:
    return sha256_json({"tenant_id": str(tenant_id), "action_type": action_type,
                        "targets": sorted(str(t) for t in target_ids)})


def approval_digest(plan: dict[str, Any]) -> str:
    """Immutable digest of everything an approval covers. Any change invalidates approval."""
    p = plain(plan)
    sim = dict(p.get("simulation_summary") or {})
    sim.pop("simulated_at", None)
    return sha256_json({k: p[k] for k in (
        "id", "tenant_id", "action_type", "registry_version", "target_asset_ids", "rationale",
        "supporting_evidence_ids", "preconditions", "expected_outcome", "rollback_description",
        "scope_hash", "policy_version", "requested_by", "expires_at")} | {"simulation": sim}
        # Only present when the author cited a run, so the digest of every plan without one is what it always was.
        | ({"simulation_run_ids": p["simulation_run_ids"]} if p.get("simulation_run_ids") else {}))


def _targets(conn: Connection, ids: list[str]) -> list[dict[str, Any]]:
    return rows(conn, "SELECT id, name, external_id, safety_class FROM assets WHERE id = ANY(CAST(:i AS uuid[]))",
                i=[str(x) for x in ids])


def _policy(conn: Connection, tenant_id: str, plan_like: dict[str, Any], role: str | None) -> Decision:
    targets = _targets(conn, plan_like["target_asset_ids"])
    stop = bool(scalar(conn, "SELECT emergency_stop FROM tenants WHERE id = :t", t=tenant_id))
    return evaluate_plan(action_type=plan_like["action_type"], actor_role=role, targets=targets,
                         requested_target_count=len(set(plan_like["target_asset_ids"])), emergency_stop=stop)


def _transition(conn: Connection, tenant_id: str, plan: dict[str, Any], new: str, actor_id: str | None,
                reason: str, decision: str = "allow", **fields: Any) -> dict[str, Any]:
    assert_transition(plan["state"], new)
    sets = ", ".join(f"{k} = CAST(:{k} AS jsonb)" if k in JSON_FIELDS else f"{k} = :{k}" for k in fields)
    params = {k: (jdump(v) if k in JSON_FIELDS else v) for k, v in fields.items()}
    updated = one(conn, f"""UPDATE action_plans SET state = :new, updated_at = now(), version = version + 1
                            {', ' + sets if sets else ''} WHERE id = :id AND version = :v RETURNING *""",
                  new=new, id=plan["id"], v=plan["version"], **params)
    if updated is None:
        raise PlanError("conflict", "plan was modified concurrently; reload and retry")
    telemetry.count("acip.plan.transitions", state=new, outcome=decision)
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action=f"plan.{new.lower()}", object_type="action_plan",
          object_id=str(plan["id"]), decision=decision, reason=reason, policy_version=POLICY_VERSION,
          before={"state": plan["state"]}, after={"state": new},
          evidence_refs=plan.get("supporting_evidence_ids") or [])
    if plan.get("incident_id"):
        execute(conn, """INSERT INTO incident_timeline (tenant_id, incident_id, at, kind, description, ref_type,
                           ref_id, actor_id) VALUES (:t, :i, now(), 'plan', :d, 'action_plan', :r, :a)""",
                t=tenant_id, i=plan["incident_id"], d=f"Plan {plan['action_type']} -> {new} (simulation only)",
                r=str(plan["id"]), a=actor_id)
    enqueue_projection(conn, tenant_id, [plan["id"], *(plan.get("target_asset_ids") or [])])
    return updated


def get_plan(conn: Connection, plan_id: str) -> dict[str, Any] | None:
    try:
        return one(conn, "SELECT * FROM action_plans WHERE id = CAST(:i AS uuid)", i=plan_id)
    except Exception:  # noqa: BLE001 - malformed id reads as not found
        return None


def _expire_if_needed(conn: Connection, tenant_id: str, plan: dict[str, Any], actor_id: str | None) -> dict[str, Any]:
    if plan["state"] not in TERMINAL and plan["state"] != "APPROVED" and plan["expires_at"] <= datetime.now(UTC):
        return _transition(conn, tenant_id, plan, "EXPIRED", actor_id, "plan expired before completion",
                           decision="deny")
    return plan


def create_plan(conn: Connection, tenant_id: str, actor_id: str, role: str, body: PlanCreate) -> tuple[dict[str, Any], bool]:
    """Returns (plan, created). Re-submitting the same idempotency key returns the same plan."""
    cited = sorted(set(body.simulation_run_ids))
    # A plan that cites nothing hashes as it did before the field existed, so an old idempotency key still matches.
    request_hash = sha256_json(body.model_dump(mode="json", exclude={"expires_in_minutes"} | (set() if cited else {"simulation_run_ids"})))
    existing = one(conn, "SELECT * FROM action_plans WHERE idempotency_key = :k", k=body.idempotency_key)
    if existing:
        if existing["provenance"].get("request_hash") != request_hash:
            raise PlanError("idempotency_conflict", "idempotency key was already used with a different request")
        return existing, False
    action = ACTIONS.get(body.action_type)
    target_ids = sorted(set(body.target_asset_ids))
    # The incident is looked up on the tenant connection before anything is stored. The foreign key cannot do it: it is
    # checked without row-level security, so an incident of another tenant would be accepted in the column (and get a
    # timeline row), and an id that exists nowhere would fail the statement. Both are stored as asked in the provenance
    # only, and the plan is invalid, with the same answer for either.
    incident_known = body.incident_id is None or bool(scalar(conn, "SELECT 1 FROM incidents WHERE id = CAST(:i AS uuid)", i=body.incident_id))
    row = one(conn, """
        INSERT INTO action_plans (tenant_id, incident_id, action_type, registry_version, target_asset_ids,
           rationale, supporting_evidence_ids, preconditions, expected_outcome, scope_hash, policy_version,
           requested_by, approval_requirements, expires_at, idempotency_key, rollback_description, state, provenance,
           simulation_run_ids)
        VALUES (:t, :inc, :at, :rv, CAST(:tg AS jsonb), :ra, CAST(:ev AS jsonb), CAST(:pre AS jsonb), :eo, :sh, :pv,
           :rb, '{}'::jsonb, :exp, :ik, :rd, 'DRAFT', CAST(:prov AS jsonb), CAST(:sims AS jsonb))
        ON CONFLICT (tenant_id, idempotency_key) DO NOTHING RETURNING *""",
              t=tenant_id, inc=body.incident_id if incident_known else None, at=body.action_type, rv=REGISTRY_VERSION, tg=jdump(target_ids),
              ra=body.rationale, ev=jdump(sorted(set(body.supporting_evidence_ids))),
              pre=jdump(list(action.preconditions) if action else []), eo=body.expected_outcome,
              sh=scope_hash(tenant_id, body.action_type, target_ids), pv=POLICY_VERSION, rb=actor_id,
              exp=datetime.now(UTC) + timedelta(minutes=body.expires_in_minutes), ik=body.idempotency_key,
              rd=body.rollback_description,
              prov=jdump({"request_hash": request_hash, "mode": "simulation-only",
                          **({} if incident_known else {"incident_asked_for_not_in_tenant": str(body.incident_id)})}),
              sims=jdump(cited))
    if row is None:  # concurrent duplicate submission
        return one(conn, "SELECT * FROM action_plans WHERE idempotency_key = :k", k=body.idempotency_key) or {}, False
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="plan.draft", object_type="action_plan",
          object_id=str(row["id"]), reason="plan drafted", policy_version=POLICY_VERSION, after={"state": "DRAFT"})
    if not incident_known:
        return _transition(conn, tenant_id, row, "INVALID", actor_id, "incident not found in tenant", "deny"), True
    ev_count = scalar(conn, "SELECT count(*) FROM evidence WHERE id = ANY(CAST(:i AS uuid[]))",
                      i=row["supporting_evidence_ids"])
    if ev_count != len(row["supporting_evidence_ids"]):
        return _transition(conn, tenant_id, row, "INVALID", actor_id,
                           "supporting evidence not found in tenant", "deny"), True
    if cited and scalar(conn, "SELECT count(*) FROM risk_scenarios WHERE id = ANY(CAST(:i AS uuid[]))", i=cited) != len(cited):
        return _transition(conn, tenant_id, row, "INVALID", actor_id, "cited simulation run not found in tenant", "deny"), True
    # A cited run is context for people. The policy decision below does not read it.
    decision = _policy(conn, tenant_id, row, role)
    if not decision.allow:
        return _transition(conn, tenant_id, row, "DENIED", actor_id, f"{decision.rule}: {decision.reason}",
                           "deny", policy_decision=decision.as_dict()), True
    return _transition(conn, tenant_id, row, "VALIDATED", actor_id, decision.reason,
                       policy_decision=decision.as_dict(),
                       approval_requirements=decision.requirements), True


def _simulate(conn: Connection, plan: dict[str, Any]) -> dict[str, Any]:
    """Deterministic simulation over tenant records. Reads only; changes nothing outside this row."""
    action = ACTIONS[plan["action_type"]]
    targets = _targets(conn, plan["target_asset_ids"])
    tids = [str(t["id"]) for t in targets]
    checks = []
    for pre in action.preconditions:
        if pre == "targets_exist":
            ok, detail = len(targets) == len(plan["target_asset_ids"]), f"{len(targets)} target(s) found"
        elif pre == "targets_not_safety_critical":
            bad = [t["external_id"] for t in targets if t["safety_class"] != "standard"]
            ok, detail = not bad, "no OT / safety-critical targets" if not bad else f"protected targets: {len(bad)}"
        elif pre == "open_finding_on_target":
            n = scalar(conn, """SELECT count(*) FROM vulnerability_findings WHERE status = 'open'
                                AND asset_id = ANY(CAST(:i AS uuid[]))""", i=tids)
            ok, detail = bool(n), f"{n} open finding(s) on targets"
        else:
            ok, detail = False, "unknown precondition"
        checks.append({"name": pre, "passed": ok, "detail": detail})
    svc_rows = rows(conn, "SELECT id, name, criticality FROM business_services")
    services = {str(s["id"]): {"name": s["name"], "criticality": s["criticality"]} for s in svc_rows}
    deps = [{"service_id": str(d["service_id"]), "depends_on_id": str(d["depends_on_id"]),
             "redundant": d["redundant"], "confidence": float(d["confidence"]),
             "dependency_type": d["dependency_type"]} for d in rows(conn, "SELECT * FROM service_dependencies")]
    supported = sorted(str(r["service_id"]) for r in rows(
        conn, "SELECT DISTINCT service_id FROM asset_services WHERE asset_id = ANY(CAST(:i AS uuid[]))", i=tids))
    if plan["action_type"] in SERVICE_IMPACT:
        impact = simulate(services, deps, supported)
        impact["interpretation"] = SERVICE_IMPACT[plan["action_type"]]
    else:
        impact = {"affected": [], "interpretation": "Internal record only; no service impact is expected.",
                  "services_supported_by_targets": [services[s]["name"] for s in supported]}
    return {"mode": "simulation", "executed": False, "external_changes": "none",
            "preconditions": checks, "all_preconditions_passed": all(c["passed"] for c in checks),
            "impact": impact, "targets": sorted(t["external_id"] for t in targets)}


def simulate_plan(conn: Connection, tenant_id: str, actor_id: str, role: str, plan_id: str) -> dict[str, Any]:
    plan = get_plan(conn, plan_id)
    if plan is None:
        raise PlanError("not_found", "plan not found", 404)
    plan = _expire_if_needed(conn, tenant_id, plan, actor_id)
    if plan["state"] == "EXPIRED":
        return plan
    if plan["state"] != "VALIDATED":
        raise PlanError("invalid_state", f"plan in state {plan['state']} cannot be simulated")
    decision = _policy(conn, tenant_id, plan, role)  # re-evaluate: policy or targets may have changed
    if not decision.allow:
        return _transition(conn, tenant_id, plan, "DENIED", actor_id, f"{decision.rule}: {decision.reason}",
                           "deny", policy_decision=decision.as_dict())
    summary = _simulate(conn, plan)
    if not summary["all_preconditions_passed"]:
        summary["simulated_at"] = datetime.now(UTC).isoformat()
        return _transition(conn, tenant_id, plan, "FAILED", actor_id, "simulation preconditions failed",
                           "deny", simulation_summary=summary)
    summary["simulated_at"] = datetime.now(UTC).isoformat()
    plan = _transition(conn, tenant_id, plan, "SIMULATED", actor_id, "simulation completed (no external change)",
                       simulation_summary=summary)
    plan = _transition(conn, tenant_id, plan, "REVIEW_REQUIRED", actor_id, "awaiting independent review",
                       approval_digest=approval_digest(plan))
    return plan


def review_plan(conn: Connection, tenant_id: str, reviewer_id: str, role: str, plan_id: str,
                body: PlanReview) -> tuple[dict[str, Any], str]:
    """Returns (plan, outcome). Refusals are recorded in plan_reviews and the audit log."""
    plan = get_plan(conn, plan_id)
    if plan is None:
        raise PlanError("not_found", "plan not found", 404)

    def record(outcome: str) -> None:
        execute(conn, """INSERT INTO plan_reviews (tenant_id, plan_id, reviewer_id, decision, digest, comment, outcome)
                         VALUES (:t, :p, :r, :d, :dg, :c, :o)""",
                t=tenant_id, p=plan["id"], r=reviewer_id, d=body.decision, dg=body.digest, c=body.comment, o=outcome)

    def refuse(outcome: str, reason: str) -> tuple[dict[str, Any], str]:
        record(outcome)
        audit(conn, tenant_id=tenant_id, actor_id=reviewer_id, action="plan.review_refused",
              object_type="action_plan", object_id=str(plan["id"]), decision="deny", reason=reason,
              policy_version=POLICY_VERSION)
        return plan, outcome

    plan = _expire_if_needed(conn, tenant_id, plan, reviewer_id)
    if plan["state"] == "EXPIRED":
        record("refused_expired")
        return plan, "refused_expired"
    if plan["state"] != "REVIEW_REQUIRED":
        return refuse("refused_invalid_state", f"plan in state {plan['state']} is not awaiting review")
    if not authorize(role, "plan.review").allow:
        return refuse("refused_role", f"role {role} may not review plans")
    if str(plan["requested_by"]) == str(reviewer_id):
        return refuse("refused_same_actor", "author and approver must be different people")
    current = approval_digest(plan)
    if body.digest != current or plan["approval_digest"] != current:
        # The plan no longer matches what was simulated / presented: it can never be approved.
        plan = _transition(conn, tenant_id, plan, "INVALID", reviewer_id,
                           "approval digest mismatch: plan changed after simulation or digest tampered", "deny")
        record("refused_digest_mismatch")
        return plan, "refused_digest_mismatch"
    if body.decision == "reject":
        plan = _transition(conn, tenant_id, plan, "REJECTED", reviewer_id, body.comment or "rejected by reviewer")
        record("rejected")
        return plan, "rejected"
    decision = _policy(conn, tenant_id, plan, "analyst")  # policy on the plan itself, at approval time
    if not decision.allow:
        plan = _transition(conn, tenant_id, plan, "DENIED", reviewer_id, f"{decision.rule}: {decision.reason}",
                           "deny", policy_decision=decision.as_dict())
        record("refused_policy")
        return plan, "refused_policy"
    plan = _transition(conn, tenant_id, plan, "APPROVED", reviewer_id, "simulation review approved")
    record("approved")
    # Verification: re-run the simulation against current state and compare with what was approved.
    fresh = _simulate(conn, plan)
    stored = dict(plan["simulation_summary"])
    stored.pop("simulated_at", None)
    if sha256_json(plain(fresh)) == sha256_json(stored):
        plan = _transition(conn, tenant_id, plan, "VERIFIED_SIMULATION", None,
                           "re-simulation matches the approved simulation; nothing was executed")
        return plan, "approved_verified"
    plan = _transition(conn, tenant_id, plan, "FAILED", None,
                       "state changed since simulation; verification failed", "deny")
    return plan, "approved_verification_failed"
