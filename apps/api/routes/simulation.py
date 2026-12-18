"""Recorded what-if simulations over the tenant's declared dependency network.

A run reads the tenant's own rows, computes, and stores its inputs and result. It reaches no other system.
"""
import uuid

from fastapi import APIRouter, Depends, Query

from apps.api.deps import ApiError, Ctx, get_ctx, paginate
from packages.core.audit import audit
from packages.core.db import jdump, one
from packages.domain.contracts import OutageSimulationCreate, ProtectionOptionsCreate
from packages.network_science import snapshot
from packages.simulation import compare, options, outage

router = APIRouter(tags=["simulation"])


def _snapshot(ctx: Ctx) -> snapshot.Snapshot:
    try:
        return snapshot.load(ctx.conn, max_nodes=snapshot.MAX_NODES, max_edges=snapshot.MAX_EDGES)
    except snapshot.SnapshotTooLarge as e:
        raise ApiError(413, "network_too_large",
                       f"This tenant's dependency network has more than {e.limit} {e.what}, which is over the limit for a "
                       "request. Nothing was computed.", {"what": e.what, "limit": e.limit}) from e


@router.post("/simulations/outage", status_code=201)
def run_outage(body: OutageSimulationCreate, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("risk.simulate")
    snap = _snapshot(ctx)
    if not snap.nodes:
        raise ApiError(409, "no_network", "No dependencies are declared for this tenant, so there is nothing to simulate.")
    if [f for f in body.fixed_failure_ids if f not in snap.nodes]:
        raise ApiError(404, "not_found", "One or more of the fixed failures are not in this tenant's dependency network.")
    if [p for p in body.protected_asset_ids if snap.nodes.get(p, {}).get("kind") != "asset"]:
        raise ApiError(404, "not_found", "One or more of the protected assets are not assets in this tenant's dependency network.")
    if set(body.protected_asset_ids) & set(body.fixed_failure_ids):
        raise ApiError(422, "contradictory_assumptions", "A node cannot be both fixed as failed and assumed protected.")
    if set(body.protection_effectiveness_by_asset) - set(body.protected_asset_ids):
        raise ApiError(422, "contradictory_assumptions", "An effectiveness was given for an asset that is not assumed protected.")
    try:
        result = outage.run(snap, trials=body.trials, seed=body.seed, asset_failure_probability=body.asset_failure_probability,
                            fixed_failures=body.fixed_failure_ids, protected=body.protected_asset_ids,
                            honor_redundancy=body.honor_redundancy, protection_effectiveness=body.protection_effectiveness,
                            effectiveness_by_asset=body.protection_effectiveness_by_asset, max_node_trials=outage.MAX_NODE_TRIALS)
    except outage.RunTooLarge as e:
        raise ApiError(413, "simulation_too_large",
                       f"{e.node_trials} asset-trials is over the limit of {outage.MAX_NODE_TRIALS} for a request. Use fewer trials. "
                       "Nothing was computed.", {"asset_trials": e.node_trials, "limit": outage.MAX_NODE_TRIALS}) from e
    row = one(ctx.conn, """INSERT INTO risk_scenarios (tenant_id, name, request, result, model_version, actor_id)
                           VALUES (:t, :n, CAST(:rq AS jsonb), CAST(:rs AS jsonb), :mv, :a) RETURNING id, created_at""",
              t=ctx.tenant_id, n=body.name, rq=jdump(body.model_dump()), rs=jdump(result), mv=outage.MODEL_VERSION, a=ctx.user_id)
    audit(ctx.conn, tenant_id=ctx.tenant_id, actor_id=ctx.user_id, action="simulation.run", object_type="risk_scenario",
          object_id=str(row["id"]), reason=f"{outage.MODEL_VERSION} seed={body.seed} trials={body.trials}", correlation_id=ctx.request_id)
    return {"id": row["id"], "name": body.name, "created_at": row["created_at"], **result}


@router.post("/simulations/protection-options", status_code=201)
def rank_protection_options(body: ProtectionOptionsCreate, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Assume each asset protected in turn, rerun the outage what-if with the same seed, and order the results.
    Recorded like any run. It creates no plan and no recommendation record."""
    ctx.require("risk.simulate")
    snap = _snapshot(ctx)
    if not snap.nodes:
        raise ApiError(409, "no_network", "No dependencies are declared for this tenant, so there is nothing to simulate.")
    if [f for f in body.fixed_failure_ids if f not in snap.nodes]:
        raise ApiError(404, "not_found", "One or more of the fixed failures are not in this tenant's dependency network.")
    if [c for c in body.candidate_asset_ids if snap.nodes.get(c, {}).get("kind") != "asset"]:
        raise ApiError(404, "not_found", "One or more of the candidates are not assets in this tenant's dependency network.")
    if set(body.candidate_asset_ids) & set(body.fixed_failure_ids):
        raise ApiError(422, "contradictory_assumptions", "A node cannot be both fixed as failed and a candidate for protection.")
    named = set(body.protection_effectiveness_by_asset) | set(body.assumed_cost_by_asset)
    if [n for n in named if snap.nodes.get(n, {}).get("kind") != "asset"] or (body.candidate_asset_ids and named - set(body.candidate_asset_ids)):
        raise ApiError(422, "contradictory_assumptions", "An effectiveness or a cost was given for an asset that is not a candidate.")
    candidates = set(body.candidate_asset_ids) or {n for n, a in snap.nodes.items() if a["kind"] == "asset"} - set(body.fixed_failure_ids)
    if (body.order_by == "reduction_per_cost" or body.cost_budget is not None) and candidates - set(body.assumed_cost_by_asset):
        raise ApiError(422, "cost_missing", "Ordering by reduction per cost, or a budget, needs an assumed cost for every candidate.",
                       {"candidates_without_cost": len(candidates - set(body.assumed_cost_by_asset))})
    try:
        result = options.rank(snap, trials=body.trials, seed=body.seed, asset_failure_probability=body.asset_failure_probability,
                              fixed_failures=body.fixed_failure_ids, candidates=body.candidate_asset_ids,
                              honor_redundancy=body.honor_redundancy, max_node_trials=outage.MAX_NODE_TRIALS, set_size=body.set_size,
                              greedy_steps=body.greedy_steps, protection_effectiveness=body.protection_effectiveness,
                              effectiveness_by_asset=body.protection_effectiveness_by_asset, cost_by_asset=body.assumed_cost_by_asset,
                              order_by=body.order_by, cost_budget=body.cost_budget)
    except outage.RunTooLarge as e:
        raise ApiError(413, "simulation_too_large",
                       f"Ranking needs {e.node_trials} asset-trials, over the limit of {outage.MAX_NODE_TRIALS} for a request (and at most "
                       f"{options.MAX_CANDIDATES} options). Use fewer trials, name fewer candidates or rank single assets. Nothing was computed.",
                       {"asset_trials": e.node_trials, "limit": outage.MAX_NODE_TRIALS}) from e
    row = one(ctx.conn, """INSERT INTO risk_scenarios (tenant_id, name, request, result, model_version, actor_id)
                           VALUES (:t, :n, CAST(:rq AS jsonb), CAST(:rs AS jsonb), :mv, :a) RETURNING id, created_at""",
              t=ctx.tenant_id, n=body.name, rq=jdump(body.model_dump()), rs=jdump(result), mv=options.MODEL_VERSION, a=ctx.user_id)
    audit(ctx.conn, tenant_id=ctx.tenant_id, actor_id=ctx.user_id, action="simulation.run", object_type="risk_scenario",
          object_id=str(row["id"]), reason=f"{options.MODEL_VERSION} seed={body.seed} trials={body.trials}", correlation_id=ctx.request_id)
    return {"id": row["id"], "name": body.name, "created_at": row["created_at"], **result}


@router.get("/simulations")
def list_runs(limit: int = Query(50, ge=1, le=200), cursor: str | None = None, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Every recorded run, of either model, newest first. The result itself is on the detail endpoint."""
    ctx.require("tenant.read")
    return paginate(ctx.conn, """SELECT id, name, model_version, created_at, actor_id, request,
                                        result->'snapshot'->>'sha256' AS snapshot_sha256 FROM risk_scenarios WHERE true""",
                    {}, limit, cursor)


def _uuid(value: str) -> str:
    try:
        return str(uuid.UUID(value))
    except ValueError:
        raise ApiError(404, "not_found", "Simulation run not found.") from None


@router.get("/simulations/compare")
def compare_runs(a: str, b: str, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Two recorded outage runs side by side. Reads the stored results; reruns nothing."""
    ctx.require("tenant.read")
    found = [one(ctx.conn, "SELECT id, name, created_at, model_version, result FROM risk_scenarios WHERE id = CAST(:i AS uuid)",
                 i=_uuid(i)) for i in (a, b)]
    if any(f is None for f in found):
        raise ApiError(404, "not_found", "Simulation run not found.")
    if any(not str(f["model_version"]).startswith(compare.MODEL_FAMILY) for f in found):
        raise ApiError(422, "not_comparable", "Only runs of the random-outage model can be compared.")
    return compare.compare(*found)


@router.get("/simulations/{run_id}")
def get_run(run_id: str, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.read")
    try:
        rid = str(uuid.UUID(run_id))
    except ValueError:
        raise ApiError(404, "not_found", "Simulation run not found.") from None
    row = one(ctx.conn, "SELECT id, name, model_version, created_at, actor_id, request, result FROM risk_scenarios WHERE id = CAST(:i AS uuid)", i=rid)
    if row is None:
        raise ApiError(404, "not_found", "Simulation run not found.")
    snap = row["result"].get("snapshot") or {}
    recorded, version = snap.get("sha256"), snap.get("version")
    current = None
    if recorded and version in snapshot.SNAPSHOT_VERSIONS:   # derived on read: has the network changed since the run?
        try:                                                 # the digest is recomputed the way the run's version made it
            current = snapshot.load(ctx.conn, max_nodes=snapshot.MAX_NODES, max_edges=snapshot.MAX_EDGES).sha256(version)
        except snapshot.SnapshotTooLarge:
            current = None
    return {**row, "network_unchanged": None if not recorded or current is None else recorded == current,
            # a run recorded before snapshot 1.1 has a digest that does not see a changed redundancy flag
            "network_check_covers_redundancy": None if current is None else version == snapshot.SNAPSHOT_VERSION}
