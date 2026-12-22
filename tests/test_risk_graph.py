"""T07 / T08 / T14 / T18 (graph rebuild part)."""
import pytest
from hypothesis import given
from hypothesis import strategies as st

from packages.core.db import execute, rows, scalar
from packages.graph.projection import project_tenant, reconcile
from packages.risk.scenario import simulate
from packages.risk.scoring import MIN_COVERAGE, MODEL_VERSION, WEIGHTS, RiskInputs, score

inputs = st.builds(
    RiskInputs,
    cvss_score=st.none() | st.floats(0, 10), epss=st.none() | st.floats(0, 1),
    criticality=st.none() | st.integers(1, 5), internet_exposed=st.none() | st.booleans(),
    control_gap=st.none() | st.floats(0, 1), kev_listed=st.booleans())


def test_t07_score_is_deterministic_and_explains_missing_inputs():
    full = RiskInputs(cvss_score=9.1, epss=0.42, criticality=5, internet_exposed=True, control_gap=1.0)
    a, b = score(full), score(full)
    assert a == b and a["model_version"] == MODEL_VERSION and a["coverage"] == 1.0 and a["uncertainty"] == "low"
    assert a["score"] == round(100 * (0.25 * 0.91 + 0.25 * 0.42 + 0.20 * 1 + 0.15 * 1 + 0.15 * 1), 2) == 83.25
    partial = score(RiskInputs(cvss_score=9.1, criticality=5, internet_exposed=True))
    assert partial["missing_inputs"] == ["control_gap", "exploitability"] and partial["coverage"] == 0.6
    assert partial["uncertainty"] == "high" and "Missing inputs: control_gap, exploitability" in partial["explanation"]
    none = score(RiskInputs(cvss_score=9.1))
    assert none["score"] is None and none["uncertainty"] == "insufficient_data" and none["coverage"] < MIN_COVERAGE
    # KEV is a separate flag, never an invented probability.
    assert score(RiskInputs(cvss_score=5, criticality=3, internet_exposed=False, kev_listed=True))["score"] == \
        score(RiskInputs(cvss_score=5, criticality=3, internet_exposed=False))["score"]
    # Unknown exposure is not treated as exposed or as not exposed.
    assert score(RiskInputs(cvss_score=5, criticality=3, epss=0.1))["components"]["exposure"] is None
    assert abs(sum(WEIGHTS.values()) - 1.0) < 1e-9


@given(inputs)
def test_t07_score_bounded_and_repeatable(i):
    r = score(i)
    assert r == score(i)
    assert r["score"] is None or 0.0 <= r["score"] <= 100.0
    assert 0.0 <= r["coverage"] <= 1.0


@given(inputs, st.floats(0, 10))
def test_t07_monotonic_in_severity(i, higher):
    if i.cvss_score is None or higher < i.cvss_score:
        return
    lo, hi = score(i), score(RiskInputs(**{**i.__dict__, "cvss_score": higher}))
    if lo["score"] is not None:
        assert hi["score"] >= lo["score"] - 0.01


def test_t07_api_exposes_coverage_and_uncertainty(tenant_a):
    tenant_a.seed()
    body = tenant_a.get("/risk/assessments").json()
    r = body["items"][0]
    assert r["model_version"] == MODEL_VERSION and r["coverage"] == 0.85 and r["inputs"]["missing_inputs"] == ["control_gap"]
    assert r["kev_flag"] is True and r["uncertainty"] == "low" and "Not a probability" in body["model"]["disclaimer"]
    first = r["score"]
    # Confirming the reported drift on the SAME asset is the only thing that supplies control_gap.
    with tenant_a.conn() as c:
        from packages.risk.service import recompute
        recompute(c, tenant_a.id)
    assert tenant_a.get("/risk/assessments").json()["items"][0]["score"] == first


SVC = {s: {"name": s.upper(), "criticality": 3} for s in "abcde"}


def dep(s, d, redundant=False, confidence=1.0):
    return {"service_id": s, "depends_on_id": d, "redundant": redundant, "confidence": confidence, "dependency_type": "runtime"}


def test_t14_scenario_with_cycle_terminates_and_follows_documented_edges_only():
    deps = [dep("b", "a"), dep("c", "b", confidence=0.5), dep("a", "c"), dep("d", "b", redundant=True)]  # a->b->c->a cycle
    r = simulate(SVC, deps, ["a"])
    got = {x["service_id"]: x for x in r["affected"]}
    assert set(got) == {"a", "b", "c", "d"} and "e" not in got            # e has no documented dependency
    assert got["c"]["path"] == ["a", "b", "c"] and got["c"]["confidence"] == 0.5 and got["c"]["depth"] == 2
    assert got["d"]["impact"] == "degraded" and got["b"]["impact"] == "disrupted"
    assert simulate(SVC, deps, ["a"], honor_redundancy=False)["degraded_count"] == 0
    assert r == simulate(SVC, list(reversed(deps)), ["a"])                 # deterministic
    shallow = simulate(SVC, deps, ["a"], max_depth=1)
    assert {x["service_id"] for x in shallow["affected"]} == {"a", "b"} and shallow["truncated_at_max_depth"]
    assert simulate(SVC, deps, ["unknown"])["affected"] == []


def test_t14_scenario_api(tenant_a, tenant_b):
    tenant_a.seed(events=False)
    tenant_b.seed(events=False)
    svc = {s["external_id"]: s["id"] for s in tenant_a.get("/services").json()["items"]}
    r = tenant_a.post("/risk/scenarios", {"name": "identity outage", "disrupted_service_ids": [svc["svc-identity"]]})
    assert r.status_code == 201
    names = [(a["name"], a["impact"], a["confidence"]) for a in r.json()["with_redundancy"]["affected"]]
    assert names == [("Identity Service (synthetic)", "disrupted", 1.0), ("Customer Portal (synthetic)", "disrupted", 0.9)]
    assert "Not a prediction" in r.json()["disclaimer"]
    assert tenant_b.post("/risk/scenarios", {"name": "cross tenant", "disrupted_service_ids": [svc["svc-identity"]]}).status_code == 404


def _graph_counts(tenant):
    from packages.graph.store import Q_COUNTS, get_store
    r = get_store().read(tenant.id, Q_COUNTS)[0]
    return r["nodes"], r["edges"]


def test_t08_projection_replay_after_crash_is_consistent(tenant_a, engines):
    from packages.graph.store import Q_DELETE_EDGES, Q_DELETE_NODES, Q_EDGE_STATE, get_store
    tenant_a.seed()
    store = get_store()
    with tenant_a.conn() as c:
        base = reconcile(c, tenant_a.id)
        assert base["consistent"] and base["projected_nodes"] > 15 and base["store"] == "neo4j"
    counts = _graph_counts(tenant_a)
    # Crash 1: Neo4j was written, then the worker died before PostgreSQL committed the acknowledgement.
    with pytest.raises(RuntimeError), tenant_a.conn() as c:
        execute(c, "UPDATE assets SET name = 'Renamed before crash (synthetic)' WHERE external_id = 'demo-web-01'")
        project_tenant(c, tenant_a.id)
        raise RuntimeError("worker crashed before commit")
    with tenant_a.conn() as c:   # Neo4j is ahead of the rolled-back source: detected, then repaired by replay
        assert not reconcile(c, tenant_a.id)["consistent"]
    # Crash 2: the graph store lost part of the projection.
    edges = store.read(tenant_a.id, Q_EDGE_STATE)
    store.write_all(tenant_a.id, [(Q_DELETE_EDGES, {"rows": edges[:5]}),
                                  (Q_DELETE_NODES, {"keys": [edges[5]["src_key"]]})])
    for _ in range(3):  # replay any number of times
        with tenant_a.conn() as c:
            project_tenant(c, tenant_a.id)
    with tenant_a.conn() as c:
        assert reconcile(c, tenant_a.id)["consistent"]
    assert _graph_counts(tenant_a) == counts


def test_t08_expired_lease_is_reclaimed(tenant_a, engines):
    from packages.core.outbox import enqueue
    from workers.outbox import run_once
    _admin, app = engines
    with tenant_a.conn() as c:
        enqueue(c, tenant_a.id, "graph.project", dedup_key="graph.project")
    with app.begin() as c:  # a worker claims the message and then dies
        claimed = rows(c, "SELECT * FROM claim_outbox('dead-worker', 50, 60)")
        assert any(str(m["tenant_id"]) == tenant_a.id for m in claimed)
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT status FROM outbox") == "processing"
        # New changes enqueue a fresh message instead of being coalesced into the in-flight one.
        enqueue(c, tenant_a.id, "graph.project", dedup_key="graph.project")
        assert scalar(c, "SELECT count(*) FROM outbox") == 2
        execute(c, "UPDATE outbox SET lease_until = now() - interval '1 second' WHERE status = 'processing'")
    for m in [m for m in claimed if str(m["tenant_id"]) != tenant_a.id]:  # hand back anything else we grabbed
        with app.begin() as c:
            c.exec_driver_sql("SELECT set_config('app.tenant_id', %s, true)", (str(m["tenant_id"]),))
            c.exec_driver_sql("UPDATE outbox SET status = 'pending', lease_until = NULL WHERE id = %s", (m["id"],))
    run_once(app)
    with tenant_a.conn() as c:
        assert {r["status"] for r in rows(c, "SELECT status FROM outbox")} == {"done"}


def test_t18_graph_can_be_rebuilt_from_source_tables(tenant_a):
    tenant_a.seed()
    from packages.graph.projection import clear_tenant
    before = _graph_counts(tenant_a)
    clear_tenant(tenant_a.id)
    assert _graph_counts(tenant_a) == (0, 0)
    with tenant_a.conn() as c:
        assert not reconcile(c, tenant_a.id)["consistent"]
        project_tenant(c, tenant_a.id)
        assert reconcile(c, tenant_a.id)["consistent"]
    assert _graph_counts(tenant_a) == before and before[0] > 15


def test_graph_queries_are_bounded_and_carry_provenance(tenant_a):
    tenant_a.seed()
    web = f"Asset:{tenant_a.asset_id('demo-web-01')}"
    g = tenant_a.get("/graph/neighborhood", params={"node_key": web, "hops": 2}).json()
    labels = {n["label"] for n in g["nodes"]}
    assert {"Asset", "SoftwareComponent", "VulnerabilityFinding", "Vulnerability", "BusinessService", "Alert", "Identity"} <= labels
    rels = {(e["src_key"].split(":")[0], e["rel"], e["dst_key"].split(":")[0]) for e in g["edges"]}
    assert {("Asset", "HAS_FINDING", "VulnerabilityFinding"), ("VulnerabilityFinding", "REFERENCES", "Vulnerability"),
            ("Asset", "SUPPORTS", "BusinessService"), ("BusinessService", "DEPENDS_ON", "BusinessService")} <= rels
    vuln = next(n for n in g["nodes"] if n["label"] == "Vulnerability")
    assert vuln["namespace"] == "synthetic" and vuln["data_label"] == "synthetic" and vuln["props"]["source"] == "synthetic-advisories"
    finding_edge = next(e for e in g["edges"] if e["rel"] == "HAS_FINDING")
    assert finding_edge["asserted"] is False and finding_edge["inference_rule_version"] == "matcher-1.5" and finding_edge["observed_at"]
    small = tenant_a.get("/graph/neighborhood", params={"node_key": web, "hops": 5, "limit": 2}).json()
    assert small["truncated"] is True and len(small["edges"]) == 2
    assert tenant_a.get("/graph/neighborhood", params={"node_key": web, "hops": 6}).status_code == 422
    assert tenant_a.get("/graph/neighborhood", params={"node_key": web, "limit": 501}).status_code == 422
    only = tenant_a.get("/graph/neighborhood", params={"node_key": web, "rel": ["SUPPORTS"]}).json()
    assert {e["rel"] for e in only["edges"]} == {"SUPPORTS"}


def _backup_url():
    """A role that can read every tenant and create a scratch database, or None."""
    import os

    from sqlalchemy import create_engine, text
    from sqlalchemy.engine import make_url

    from tests.conftest import ADMIN_URL
    candidates = [os.environ.get("ACIP_TEST_BACKUP_DATABASE_URL"), ADMIN_URL,
                  make_url(ADMIN_URL).set(username="acip_backup", password="acip_backup_dev").render_as_string(hide_password=False)]
    for url in filter(None, candidates):
        try:
            with create_engine(url).connect() as c:
                if c.execute(text("SELECT (rolsuper OR rolbypassrls) AND (rolsuper OR rolcreatedb) FROM pg_roles "
                                  "WHERE rolname = current_user")).scalar():
                    return url
        except Exception:  # noqa: BLE001, S112 - role simply not available here
            continue
    return None


def test_t18_backup_restore_drill(tenant_a, tenant_b):
    """pg_dump -> restore into a scratch database -> counts, audit chains, isolation, graph comparison."""
    import shutil

    from scripts.restore_drill import DrillError, run_drill
    from tests.conftest import ADMIN_URL
    tenant_a.seed()
    tenant_b.seed(events=False)
    from sqlalchemy import create_engine, text
    with create_engine(ADMIN_URL).connect() as c:
        owner_reads_all = c.execute(text("SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user")).scalar()
    if not owner_reads_all:
        # The plain owner role must be refused: under FORCE RLS its dump would silently miss tenant rows.
        with pytest.raises(DrillError, match="BYPASSRLS"):
            run_drill(ADMIN_URL, "acip_app", "acip_app_dev")
    url = _backup_url()
    if url is None or not shutil.which("pg_dump") or not shutil.which("pg_restore"):
        pytest.skip("no backup-capable role or PostgreSQL client tools available")
    # Shared reference data (for example ATT&CK) loaded by one tenant leaves other tenants' projections
    # stale until their next projection; the drill compares every tenant, so bring them all up to date.
    from packages.core.db import tenant_conn
    from packages.graph.projection import project_tenant
    from tests.conftest import CREATED_TENANTS
    for tid in CREATED_TENANTS:
        with tenant_conn(tenant_a.app, tid) as c:
            project_tenant(c, tid)
    # The SQL path is what a newer pg client against an older server uses; exercise both.
    sql_report = run_drill(url, "acip_app", "acip_app_dev", force_sql=True)
    assert sql_report["ok"], sql_report
    report = run_drill(url, "acip_app", "acip_app_dev")
    assert report["ok"], report
    assert report["checks"] == {"row_counts_match": True, "tenant_isolation_after_restore": True,
                                "audit_chains_verify": True, "graph_matches_restored_tables": True}
    assert report["tenants"] >= 2 and report["rows"] > 50 and report["tables_with_forced_rls"] > 10 and report["graph_rows_compared"] > 0
    with tenant_a.admin.connect() as c:   # the scratch database is gone
        assert scalar(c, "SELECT count(*) FROM pg_database WHERE datname = :d", d=report["restored_into"]) == 0


def test_projection_writes_only_what_changed(tenant_a):
    tenant_a.seed()
    with tenant_a.conn() as c:
        again = project_tenant(c, tenant_a.id)
        assert (again["nodes_written"], again["edges_written"], again["nodes_deleted"], again["edges_deleted"]) == (0, 0, 0, 0)
        assert again["nodes"] > 20 and reconcile(c, tenant_a.id)["consistent"]
        execute(c, "UPDATE assets SET name = 'Renamed (synthetic)' WHERE external_id = 'demo-web-01'")
        one_change = project_tenant(c, tenant_a.id)
        assert (one_change["nodes_written"], one_change["edges_written"]) == (1, 0) and reconcile(c, tenant_a.id)["consistent"]
        execute(c, "DELETE FROM asset_services WHERE asset_id = (SELECT id FROM assets WHERE external_id = 'demo-web-01')")
        removed = project_tenant(c, tenant_a.id)
        assert removed["edges_deleted"] >= 1 and removed["nodes_deleted"] == 0 and reconcile(c, tenant_a.id)["consistent"]


def test_graph_store_outage_is_reported_not_shown_as_an_empty_graph(tenant_a, monkeypatch):
    from neo4j.exceptions import ServiceUnavailable

    from apps.api.routes import intel
    from packages.core.outbox import enqueue
    from workers import outbox as worker
    tenant_a.seed()
    web = f"Asset:{tenant_a.asset_id('demo-web-01')}"

    def down(*_a, **_k):
        raise ServiceUnavailable("graph store is down")

    monkeypatch.setattr(intel, "get_store", down)
    for path, params in (("/graph/neighborhood", {"node_key": web}), ("/graph/nodes", {}), ("/graph/reconcile", {})):
        r = tenant_a.get(path, params=params)
        assert r.status_code == 503 and r.json()["error"]["code"] == "graph_unavailable", r.text
    ready = tenant_a.client.get("/api/v1/health/ready")
    assert ready.status_code == 503 and ready.json()["checks"] == {"database": "ok", "schema": "ok", "graph": "unreachable"}
    assert tenant_a.get("/assets").status_code == 200 and tenant_a.get("/alerts").status_code == 200   # the rest still works
    # A projection job that cannot reach the store is kept and retried, not lost.
    with tenant_a.conn() as c:
        enqueue(c, tenant_a.id, "graph.project", dedup_key="graph.project")
    assert worker.run_once(tenant_a.app, handlers={**worker.HANDLERS, "graph.project": down}) == 0
    with tenant_a.conn() as c:
        row = rows(c, "SELECT status, attempts, last_error FROM outbox WHERE topic = 'graph.project' ORDER BY created_at DESC LIMIT 1")[0]
        assert row["status"] == "pending" and "ServiceUnavailable" in row["last_error"]
        execute(c, "UPDATE outbox SET available_at = now() WHERE status = 'pending'")
    monkeypatch.undo()
    tenant_a.drain()
    assert tenant_a.get("/graph/reconcile", role="tenant_admin").json()["consistent"] is True
    assert tenant_a.client.get("/api/v1/health/ready").json()["checks"]["graph"] == "ok"


def test_concurrent_projection_and_requeue_during_failure(tenant_a):
    """Two workers on one tenant (as in the Compose demo: the API's inline worker and a seeding
    process) must neither collide in Neo4j nor trip over the one-pending-message-per-key rule."""
    from concurrent.futures import ThreadPoolExecutor

    from packages.core.db import one
    from packages.core.outbox import enqueue
    from packages.graph.projection import clear_tenant, project_tenant, reconcile
    from workers import outbox as worker
    tenant_a.seed()
    clear_tenant(tenant_a.id)

    def project(_):
        with tenant_a.conn() as c:
            return project_tenant(c, tenant_a.id)

    with ThreadPoolExecutor(max_workers=6) as pool:
        stats = list(pool.map(project, range(6)))       # any exception here fails the test
    assert all(s["nodes"] == stats[0]["nodes"] > 0 for s in stats)
    assert sum(1 for s in stats if s["nodes_written"]) == 1                      # serialised: only the first one writes
    with tenant_a.conn() as c:
        assert reconcile(c, tenant_a.id)["consistent"]
        # A message fails while the same work has been queued again.
        first = enqueue(c, tenant_a.id, "graph.project", dedup_key="graph.project")

    def fail_after_requeue(conn, tenant_id, payload):
        with tenant_a.conn() as other:           # another request queues the same work meanwhile
            enqueue(other, tenant_id, "graph.project", dedup_key="graph.project")
        raise RuntimeError("graph store unavailable")

    assert worker.run_once(tenant_a.app, handlers={**worker.HANDLERS, "graph.project": fail_after_requeue}) == 0
    with tenant_a.conn() as c:
        states = rows(c, "SELECT id, status, last_error FROM outbox WHERE dedup_key = 'graph.project' AND status <> 'done' "
                         "OR last_error LIKE 'superseded%' ORDER BY created_at")
        superseded = [s for s in states if s["status"] == "done"]
        pending = [s for s in states if s["status"] == "pending"]
        assert len(superseded) == 1 and "RuntimeError: graph store unavailable" in superseded[0]["last_error"]
        assert len(pending) == 1 and (first is None or str(pending[0]["id"]) != str(first))
    assert tenant_a.drain() >= 1                                                  # the newer message does the work
    with tenant_a.conn() as c:
        assert one(c, "SELECT count(*) AS n FROM outbox WHERE status = 'pending'")["n"] == 0


def test_impact_and_dependency_paths_follow_declared_edges_only(tenant_a, tenant_b):
    from packages.graph import query as gq
    from packages.graph import store as gs
    tenant_a.seed(events=False)
    tenant_b.seed(events=False)
    # A chain with a cycle and two equally short routes: t1 -> t2 -> t3 -> t1, t4 -> t2, t4 -> t5 -> t3.
    names = [f"svc-path-{i}" for i in range(1, 6)]
    deps = [(1, 2), (2, 3), (3, 1), (4, 2), (4, 5), (5, 3)]
    r = tenant_a.post("/imports/assets", {
        "data_label": "synthetic", "source": "synthetic-fixture:path-test",
        "services": [{"external_id": n, "name": n, "owner": "test", "criticality": 3} for n in names],
        "dependencies": [{"service": names[a - 1], "depends_on": names[b - 1], "dependency_type": "runtime",
                          "redundant": False, "confidence": 0.5 + a / 10} for a, b in deps],
        "assets": [{"external_id": "path-host-01", "name": "path host", "asset_type": "server", "environment": "test",
                    "owner": "test", "criticality": 2, "internet_exposed": False, "tags": ["synthetic"],
                    "services": [names[2]]}]})
    assert r.status_code == 201, r.text
    tenant_a.drain()
    svc = {s["external_id"]: f"BusinessService:{s['id']}" for s in tenant_a.get("/services").json()["items"]}
    idp, web, ws = (f"Asset:{tenant_a.asset_id(x)}" for x in ("demo-idp-01", "demo-web-01", "demo-workstation-01"))

    # The identity host supports the identity service; the portal declares a dependency on that service.
    imp = tenant_a.get("/graph/impact", params={"node_key": idp}).json()
    assert [(s["node_key"], s["distance"]) for s in imp["services"]] == [(svc["svc-identity"], 1), (svc["svc-customer-portal"], 2)]
    portal = imp["services"][1]
    assert portal["path"] == [idp, svc["svc-identity"], svc["svc-customer-portal"]]
    assert [s["rel"] for s in portal["steps"]] == ["SUPPORTS", "DEPENDS_ON"] and portal["weakest_confidence"] == 0.9
    assert portal["name"] == "Customer Portal (synthetic)" and "not a prediction" in imp["basis"] and imp["truncated"] is False
    assert {n["node_key"] for n in imp["nodes"]} == {idp, svc["svc-identity"], svc["svc-customer-portal"]}
    # The hop limit counts the SUPPORTS step.
    assert [s["node_key"] for s in tenant_a.get("/graph/impact", params={"node_key": idp, "hops": 1}).json()["services"]] == [svc["svc-identity"]]
    # Nothing declares a dependency on the portal, and the workstation supports no service: an empty
    # answer, stated with its basis, not an error.
    assert [s["node_key"] for s in tenant_a.get("/graph/impact", params={"node_key": web}).json()["services"]] == [svc["svc-customer-portal"]]
    assert tenant_a.get("/graph/impact", params={"node_key": ws}).json()["services"] == []

    # A cycle terminates, the start service is not its own dependent, and distances are shortest.
    cyc = tenant_a.get("/graph/impact", params={"node_key": svc["svc-path-3"]}).json()
    assert {s["node_key"]: s["distance"] for s in cyc["services"]} == {
        svc["svc-path-2"]: 1, svc["svc-path-5"]: 1, svc["svc-path-1"]: 2, svc["svc-path-4"]: 2}
    host = tenant_a.get("/graph/impact", params={"node_key": f"Asset:{tenant_a.asset_id('path-host-01')}", "limit": 2}).json()
    assert len(host["services"]) == 2 and host["truncated"] is True and host["services"][0]["distance"] == 1

    # Both shortest routes from 4 to 3 are returned, in the direction of the declared edges.
    p = tenant_a.get("/graph/paths", params={"from": svc["svc-path-4"], "to": svc["svc-path-3"]}).json()
    assert sorted(x["path"][1] for x in p["paths"]) == sorted([svc["svc-path-2"], svc["svc-path-5"]])
    assert all(x["length"] == 2 for x in p["paths"]) and sorted(x["weakest_confidence"] for x in p["paths"]) == [0.7, 0.9]
    assert all(s["src_key"] == a and s["dst_key"] == b for x in p["paths"]
               for s, a, b in zip(x["steps"], x["path"][:-1], x["path"][1:], strict=True))
    across = tenant_a.get("/graph/paths", params={"from": web, "to": svc["svc-identity"]}).json()
    assert [x["path"] for x in across["paths"]] == [[web, svc["svc-customer-portal"], svc["svc-identity"]]]
    # No declared path in that direction, or none within the limit: an empty list with the basis.
    none = tenant_a.get("/graph/paths", params={"from": svc["svc-identity"], "to": svc["svc-customer-portal"]}).json()
    assert none["paths"] == [] and "Declared" in none["basis"]
    assert tenant_a.get("/graph/paths", params={"from": svc["svc-path-4"], "to": svc["svc-path-3"], "hops": 1}).json()["paths"] == []

    # Bounds and input rules.
    assert tenant_a.get("/graph/impact", params={"node_key": idp, "hops": gs.MAX_PATH_HOPS + 1}).status_code == 422
    alert_like = f"Alert:{tenant_a.asset_id('demo-idp-01')}"
    assert tenant_a.get("/graph/impact", params={"node_key": alert_like}).status_code == 422
    assert tenant_a.get("/graph/paths", params={"from": alert_like, "to": idp}).status_code == 422
    assert tenant_a.get("/graph/impact", params={"node_key": "Asset:00000000-0000-0000-0000-000000000000"}).status_code == 404

    # Another tenant cannot start from, end at, or pass through this tenant's nodes.
    assert tenant_b.get("/graph/impact", params={"node_key": idp}).status_code == 404
    b_svc = {s["external_id"]: f"BusinessService:{s['id']}" for s in tenant_b.get("/services").json()["items"]}
    assert tenant_b.get("/graph/paths", params={"from": b_svc["svc-customer-portal"], "to": svc["svc-identity"]}).status_code == 404
    store = gs.get_store()
    assert store.read(tenant_b.id, gs.Q_DEPENDENTS, roots=[svc["svc-identity"]], h=5, lim=10, hard=False) == []
    assert store.read(tenant_b.id, gs.Q_PATHS, src=svc["svc-path-4"], dst=svc["svc-path-3"], h=5, lim=10) == []
    b_imp = tenant_b.get("/graph/impact", params={"node_key": f"Asset:{tenant_b.asset_id('demo-idp-01')}"}).json()
    assert {s["node_key"] for s in b_imp["services"]} == {b_svc["svc-identity"], b_svc["svc-customer-portal"]}
    # Every path template checks the tenant on every node and relationship of the path, and carries a
    # literal upper bound.
    for q in gs.PATH_QUERIES:
        assert gs.PATH_GUARD in q and f"*..{gs.MAX_PATH_HOPS}]" in q
    with pytest.raises(ValueError):
        gq.impact(tenant_a.id, alert_like)


def test_impact_separates_redundant_dependencies_and_relies_on_lists_what_is_open(tenant_a, tenant_b):
    from packages.graph import query as gq
    tenant_a.seed()
    tenant_b.seed(events=False)
    # r2 -> r1 is declared redundant; r3 reaches r1 only through redundant dependencies; r4 and r5 do not.
    names = [f"svc-red-{i}" for i in range(1, 6)]
    deps = [(2, 1, True), (3, 2, False), (4, 1, False), (3, 4, True), (5, 4, False)]
    r = tenant_a.post("/imports/assets", {
        "data_label": "synthetic", "source": "synthetic-fixture:redundancy-test",
        "services": [{"external_id": n, "name": n, "owner": "test", "criticality": 3} for n in names],
        "dependencies": [{"service": names[a - 1], "depends_on": names[b - 1], "dependency_type": "runtime",
                          "redundant": red, "confidence": 1.0} for a, b, red in deps]})
    assert r.status_code == 201, r.text
    tenant_a.drain()
    svc = {s["external_id"]: f"BusinessService:{s['id']}" for s in tenant_a.get("/services").json()["items"]}
    imp = tenant_a.get("/graph/impact", params={"node_key": svc["svc-red-1"]}).json()
    got = {s["name"]: (s["distance"], s["only_through_redundant_dependency"]) for s in imp["services"]}
    assert got == {"svc-red-2": (1, True), "svc-red-4": (1, False), "svc-red-3": (2, True), "svc-red-5": (2, False)}
    assert any(st["redundant"] is True for s in imp["services"] if s["name"] == "svc-red-2" for st in s["steps"])
    assert "redundant" in imp["basis"]
    # A service one step away over a fallback that also has a longer route without one is not "only through a fallback",
    # however few steps were asked for.
    r = tenant_a.post("/imports/assets", {
        "data_label": "synthetic", "source": "synthetic-fixture:redundancy-test",
        "services": [{"external_id": "svc-red-6", "name": "svc-red-6", "owner": "test", "criticality": 3}],
        "dependencies": [{"service": "svc-red-6", "depends_on": "svc-red-1", "dependency_type": "runtime", "redundant": True, "confidence": 1.0},
                         {"service": "svc-red-6", "depends_on": "svc-red-5", "dependency_type": "runtime", "redundant": False,
                          "confidence": 1.0}]})
    assert r.status_code == 201, r.text
    tenant_a.drain()
    near = tenant_a.get("/graph/impact", params={"node_key": svc["svc-red-1"], "hops": 1}).json()
    flags = {s["name"]: s["only_through_redundant_dependency"] for s in near["services"]}
    assert flags == {"svc-red-2": True, "svc-red-4": False, "svc-red-6": False}
    # The demo dependency is not redundant, and an asset's own service never is.
    idp = f"Asset:{tenant_a.asset_id('demo-idp-01')}"
    assert [s["only_through_redundant_dependency"] for s in tenant_a.get("/graph/impact", params={"node_key": idp}).json()["services"]] == [False, False]

    # The portal rests on its own host and, through the identity service, on the identity host.
    web = f"Asset:{tenant_a.asset_id('demo-web-01')}"
    rel = tenant_a.get("/graph/relies-on", params={"node_key": svc["svc-customer-portal"]}).json()
    assert [(s["name"], s["distance"]) for s in rel["services"]] == [("Customer Portal (synthetic)", 0), ("Identity Service (synthetic)", 1)]
    assets = {a["node_key"]: a for a in rel["assets"]}
    assert set(assets) == {web, idp} and rel["assets"][0]["node_key"] == web          # what has something open comes first
    assert assets[web]["via_services"] == [svc["svc-customer-portal"]] and assets[idp]["via_services"] == [svc["svc-identity"]]
    finding = assets[web]["open_findings"][0]
    assert finding["vulnerability"] == "FIXTURE-ADV-0001" and finding["kev_listed"] is True and finding["confidence"] == 0.9
    assert assets[web]["open_alerts"] and all(a["status"] != "closed" for a in assets[web]["open_alerts"])
    assert {i["name"] for i in assets[idp]["authorized_identities"]} == {"portal service account (synthetic)", "Pat Example (synthetic)"}
    assert "not observed access" in rel["basis"] and rel["truncated"] is False
    # Closing the alerts and resolving the finding removes them from the answer once projected.
    with tenant_a.conn() as c:
        execute(c, "UPDATE alerts SET status = 'closed' WHERE asset_id = :a", a=web.split(":")[1])
        execute(c, "UPDATE vulnerability_findings SET status = 'resolved' WHERE asset_id = :a", a=web.split(":")[1])
        project_tenant(c, tenant_a.id, asset_ids=[web.split(":")[1]])
    after = {a["node_key"]: a for a in tenant_a.get("/graph/relies-on", params={"node_key": svc["svc-customer-portal"]}).json()["assets"]}
    assert after[web]["open_findings"] == [] and after[web]["open_alerts"] == []
    # From a single asset: that asset only. The identity service depends on nothing.
    one = tenant_a.get("/graph/relies-on", params={"node_key": idp}).json()
    assert one["services"] == [] and [a["node_key"] for a in one["assets"]] == [idp]
    assert [a["node_key"] for a in tenant_a.get("/graph/relies-on", params={"node_key": svc["svc-identity"]}).json()["assets"]] == [idp]
    assert tenant_a.get("/graph/relies-on", params={"node_key": svc["svc-customer-portal"], "limit": 1}).json()["truncated"] is True
    # Input rules and tenant isolation.
    assert tenant_a.get("/graph/relies-on", params={"node_key": f"Alert:{web.split(':')[1]}"}).status_code == 422
    assert tenant_a.get("/graph/relies-on", params={"node_key": web, "hops": 9}).status_code == 422
    assert tenant_b.get("/graph/relies-on", params={"node_key": svc["svc-customer-portal"]}).status_code == 404
    b_svc = {s["external_id"]: f"BusinessService:{s['id']}" for s in tenant_b.get("/services").json()["items"]}
    b_rel = tenant_b.get("/graph/relies-on", params={"node_key": b_svc["svc-customer-portal"]}).json()
    assert {a["node_key"] for a in b_rel["assets"]} == {f"Asset:{tenant_b.asset_id(x)}" for x in ("demo-web-01", "demo-idp-01")}
    with pytest.raises(ValueError):
        gq.relies_on(tenant_a.id, "Alert:x")


def test_large_projection_is_written_in_bounded_transactions_and_a_stop_is_repaired(tenant_a, monkeypatch):
    """A difference above ATOMIC_ROWS is committed in batches, additions first. Stopping part-way leaves a
    graph that reconcile reports as inconsistent and that never holds less than before; a replay repairs it."""
    from packages.graph import projection
    from packages.graph import store as gs
    from packages.graph.projection import clear_tenant
    tenant_a.seed()
    store = gs.get_store()
    with tenant_a.conn() as c:
        whole = reconcile(c, tenant_a.id)
    assert whole["consistent"]
    counts = _graph_counts(tenant_a)
    monkeypatch.setattr(projection, "ATOMIC_ROWS", 1)
    monkeypatch.setattr(projection, "BATCH_ROWS", 1)
    monkeypatch.setattr(projection, "WRITE_SESSIONS", 1)    # one session, one order; several sessions are tested below
    monkeypatch.setattr(gs, "DELETE_BATCH", 5)
    clear_tenant(tenant_a.id)                      # more than one bounded delete
    assert _graph_counts(tenant_a) == (0, 0)
    with tenant_a.conn() as c:
        stats = project_tenant(c, tenant_a.id)
        assert stats["transactions"] > 5 and reconcile(c, tenant_a.id)["consistent"]
    assert _graph_counts(tenant_a) == counts

    # A source change large enough to be batched, stopped after the first transaction.
    class Stops(gs.GraphStore):
        def __init__(self, inner):
            self.driver = inner.driver

        def write_each(self, tenant_id, statements):
            super().write_each(tenant_id, statements[:1])
            raise RuntimeError("graph store stopped")

    with tenant_a.conn() as c:
        execute(c, "UPDATE assets SET name = name || ' (renamed, synthetic)'")
        before = {r["node_key"] for r in store.read(tenant_a.id, gs.Q_NODE_STATE)}
        with pytest.raises(RuntimeError):
            project_tenant(c, tenant_a.id, store=Stops(store))
        part = reconcile(c, tenant_a.id)
        assert not part["consistent"] and part["missing_nodes"] == 0
        assert before <= {r["node_key"] for r in store.read(tenant_a.id, gs.Q_NODE_STATE)}
        project_tenant(c, tenant_a.id)
        assert reconcile(c, tenant_a.id)["consistent"]
    assert _graph_counts(tenant_a) == counts

    # A small difference still commits as one transaction.
    monkeypatch.setattr(projection, "ATOMIC_ROWS", 5000)
    with tenant_a.conn() as c:
        execute(c, "UPDATE assets SET name = 'One more name (synthetic)' WHERE external_id = 'demo-web-01'")
        assert project_tenant(c, tenant_a.id)["transactions"] == 1
        assert project_tenant(c, tenant_a.id)["transactions"] == 0


def test_large_projection_over_several_sessions_gives_the_same_graph_and_a_stop_is_repaired(tenant_a, monkeypatch):
    """Owner decision D-12: the additions of a batched write go over several sessions, nodes before edges, removals
    last in one session. The graph is the one a single session writes; a stop or a refused group is repaired."""
    from neo4j.exceptions import TransientError

    from packages.graph import projection
    from packages.graph import store as gs
    from packages.graph.projection import clear_tenant
    tenant_a.seed()
    store = gs.get_store()
    key = lambda r: tuple(sorted((k, str(v)) for k, v in r.items()))  # noqa: E731
    state = lambda: (sorted(map(key, store.read(tenant_a.id, gs.Q_NODE_STATE))), sorted(map(key, store.read(tenant_a.id, gs.Q_EDGE_STATE))))  # noqa: E731
    monkeypatch.setattr(projection, "ATOMIC_ROWS", 1)
    monkeypatch.setattr(projection, "BATCH_ROWS", 3)
    monkeypatch.setattr(projection, "WRITE_SESSIONS", 1)
    clear_tenant(tenant_a.id)
    with tenant_a.conn() as c:
        one = project_tenant(c, tenant_a.id)
        assert one["write_sessions"] == 1 and reconcile(c, tenant_a.id)["consistent"]
    single = state()
    # The same source written again from nothing over four sessions.
    monkeypatch.setattr(projection, "WRITE_SESSIONS", 4)
    clear_tenant(tenant_a.id)
    order: list[str] = []

    class Watches(gs.GraphStore):
        def __init__(self, inner):
            self.driver = inner.driver

        def write_groups(self, tenant_id, groups, sessions):
            order.append("edges" if "MATCH (a:Entity" in groups[0][0][0] else "nodes")
            return super().write_groups(tenant_id, groups, sessions)

        def write_each(self, tenant_id, statements):
            order.append("removals")
            return super().write_each(tenant_id, statements)

    with tenant_a.conn() as c:
        four = project_tenant(c, tenant_a.id, store=Watches(store))
        assert four["write_sessions"] == 4 and four["groups_written_again"] == 0 and four["transactions"] == one["transactions"]
        assert reconcile(c, tenant_a.id)["consistent"]
    assert order == ["nodes", "edges", "removals"] and state() == single

    # A group Neo4j refuses in its session is written again afterwards in one session; nothing is lost.
    class Refuses(gs.GraphStore):
        def __init__(self, inner):
            self.driver, self.refused, self.lock = inner.driver, 0, __import__("threading").Lock()

        def write_each(self, tenant_id, statements):
            return super().write_each(tenant_id, statements)

    refusing = Refuses(store)
    real_session = refusing.driver.session

    class Session:
        def __init__(self):
            self.s = real_session()

        def __enter__(self):
            self.s.__enter__()
            return self

        def __exit__(self, *a):
            return self.s.__exit__(*a)

        def __getattr__(self, name):
            return getattr(self.s, name)

        def execute_write(self, fn):
            import threading
            if threading.current_thread().name.startswith("graph-write"):
                with refusing.lock:
                    refuse = refusing.refused < 2
                    refusing.refused += refuse
                if refuse:
                    raise TransientError("lock wait (test)")
            return self.s.execute_write(fn)

    clear_tenant(tenant_a.id)
    monkeypatch.setattr(refusing.driver, "session", Session)
    with tenant_a.conn() as c:
        retried = project_tenant(c, tenant_a.id, store=refusing)
    monkeypatch.undo()
    assert retried["groups_written_again"] == 2 and state() == single

    # A stop during the edge phase leaves every node and no fewer rows than before; a replay repairs it.
    monkeypatch.setattr(projection, "ATOMIC_ROWS", 1)
    monkeypatch.setattr(projection, "BATCH_ROWS", 3)
    monkeypatch.setattr(projection, "WRITE_SESSIONS", 4)

    class Stops(gs.GraphStore):
        def __init__(self, inner):
            self.driver, self.calls = inner.driver, 0

        def write_groups(self, tenant_id, groups, sessions):
            self.calls += 1
            if self.calls == 2:
                super().write_groups(tenant_id, groups[:1], sessions)
                raise RuntimeError("graph store stopped")
            return super().write_groups(tenant_id, groups, sessions)

    clear_tenant(tenant_a.id)
    with tenant_a.conn() as c:
        with pytest.raises(RuntimeError):
            project_tenant(c, tenant_a.id, store=Stops(store))
        part = reconcile(c, tenant_a.id)
        assert not part["consistent"] and part["missing_nodes"] == 0 and part["missing_edges"] > 0 and part["stale_nodes"] == 0
        project_tenant(c, tenant_a.id)
        assert reconcile(c, tenant_a.id)["consistent"]
    assert state() == single


def test_reconcile_and_projection_read_the_graph_in_pages_with_the_same_result(tenant_a, monkeypatch):
    from packages.graph import store as gs
    tenant_a.seed()
    store = gs.get_store()

    def both():
        with tenant_a.conn() as c:
            monkeypatch.setattr(gs, "STATE_PAGE", 5000)
            whole = reconcile(c, tenant_a.id)
            monkeypatch.setattr(gs, "STATE_PAGE", 3)
            paged = reconcile(c, tenant_a.id)
        assert paged == whole
        return paged

    assert both()["consistent"]
    edges = store.read(tenant_a.id, gs.Q_EDGE_STATE)
    assert len(edges) > 9                                      # several pages of three nodes, with edges in each
    store.write_all(tenant_a.id, [
        (gs.Q_DELETE_EDGES, {"rows": edges[:2]}),
        (gs.Q_UPSERT_NODES, {"rows": [{"node_key": "Asset:zz-stale", "label": "Asset", "ref_id": None, "namespace": None, "data_label": "synthetic",
                                       "name": "stale (synthetic)", "props_json": "{}", "state": "x", "projection_version": "x", "owner": None,
                                       "status": None}]}),
        ("MATCH (n:Entity {tenant_id: $t, node_key: $k}) SET n.state = 'changed'", {"k": edges[5]["src_key"]})])
    drift = both()
    assert not drift["consistent"] and drift["missing_edges"] == 2 and drift["stale_nodes"] == 1 and drift["outdated"] == 1
    with tenant_a.conn() as c:                                 # the projection reads the same pages and repairs all three
        stats = project_tenant(c, tenant_a.id)
        assert stats["edges_written"] == 2 and stats["nodes_deleted"] == 1 and stats["nodes_written"] == 1
    assert both()["consistent"]


def test_one_whole_tenant_projection_covers_what_the_rest_of_the_batch_queued(tenant_a):
    """Projection messages go last in a batch, and a whole-tenant run closes the projection messages
    still waiting, because it reads after they were queued. A failed run leaves them waiting."""
    from packages.core.outbox import enqueue, enqueue_projection
    from packages.graph.projection import reconcile
    from workers import outbox as worker
    tenant_a.seed()
    tenant_a.drain()
    order: list[str] = []
    with tenant_a.conn() as c:
        asset = str(scalar(c, "SELECT id FROM assets ORDER BY external_id LIMIT 1"))
        enqueue_projection(c, tenant_a.id)                      # queued first, as an import does
        enqueue(c, tenant_a.id, "risk.recompute", dedup_key="risk.recompute")

    def change_and_queue(conn, tenant_id, payload):            # stands for detection raising alerts
        order.append("other")
        execute(conn, "UPDATE assets SET name = name || ' (renamed)' WHERE id = :a", a=asset)
        enqueue_projection(conn, tenant_id)                     # a second whole-tenant message
        enqueue_projection(conn, tenant_id, [asset])            # and a scoped one

    def projecting(conn, tenant_id, payload):
        order.append("scoped projection" if payload.get("asset_ids") else "project")
        return worker.project(conn, tenant_id, payload)

    def failing(conn, tenant_id, payload):
        worker.project(conn, tenant_id, payload)
        raise RuntimeError("stopped after the write")

    handlers = {**worker.HANDLERS, "risk.recompute": change_and_queue}
    assert worker.run_once(tenant_a.app, handlers={**handlers, "graph.project": failing}) == 1
    with tenant_a.conn() as c:
        # The failed run closed nothing: the two messages queued meanwhile still wait (the failed one itself is
        # superseded by the newer whole-tenant message, as before this change).
        assert scalar(c, "SELECT count(*) FROM outbox WHERE topic = 'graph.project' AND status = 'pending'") == 2
        enqueue(c, tenant_a.id, "risk.recompute", dedup_key="risk.recompute")   # newest message of the next batch
    order.clear()
    worker.run_once(tenant_a.app, handlers={**handlers, "graph.project": projecting})
    with tenant_a.conn() as c:
        left = rows(c, "SELECT status, attempts, last_error FROM outbox WHERE topic = 'graph.project' ORDER BY created_at")
        assert not [m for m in left if m["status"] == "pending"]
        covered = [m for m in left if m["last_error"] == "covered by a whole-tenant projection"]
        assert covered and all(m["attempts"] == 0 and m["status"] == "done" for m in covered)
        assert reconcile(c, tenant_a.id)["consistent"]          # the rename is in the graph
    # One whole-tenant run, after the other handler; the scoped message claimed in the same batch still runs.
    assert order[0] == "other" and sorted(order[1:]) == ["project", "scoped projection"]


def test_node_search_for_one_label_gives_what_the_unlabelled_search_gives_for_it(tenant_a, tenant_b):
    """With a label the search uses a template that names the label in the pattern (so the index is used).
    It must list exactly the nodes of that label the general search lists, for this tenant only."""
    from packages.graph import query as gq
    tenant_a.seed()
    tenant_a.drain()
    tenant_b.seed()
    tenant_b.drain()
    everything = gq.search_nodes(tenant_a.id, None, None, 200)
    labels = {n["label"] for n in everything}
    assert {"Asset", "BusinessService", "Alert"} <= labels and len(everything) < 200
    for label in sorted(labels):
        assert gq.search_nodes(tenant_a.id, label, None, 200) == [n for n in everything if n["label"] == label]
    named = gq.search_nodes(tenant_a.id, "Asset", "WEB SERVER", 200)
    assert named and named == [n for n in gq.search_nodes(tenant_a.id, None, "web server", 200) if n["label"] == "Asset"]
    assert gq.search_nodes(tenant_a.id, "Asset", "no such name", 200) == []
    assert len(gq.search_nodes(tenant_a.id, "Asset", None, 1)) == 1
    mine = {n["node_key"] for n in gq.search_nodes(tenant_a.id, "Asset", None, 200)}
    assert mine and not mine & {n["node_key"] for n in gq.search_nodes(tenant_b.id, "Asset", None, 200)}


def test_only_a_transient_refusal_is_written_again_and_any_other_error_stops_every_session():
    """No database: a driver that refuses chosen statements. A fault that will not go away must not be retried group by group."""
    import threading
    import time

    from neo4j.exceptions import ClientError, TransientError

    from packages.graph import store as gs
    ran, lock = [], threading.Lock()

    class Session:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def execute_write(self, fn):
            class Tx:
                def run(self, q, **p):
                    if p["kind"] == "broken":
                        raise ClientError("the database is read-only (test)")
                    if p["kind"] == "busy" and threading.current_thread().name.startswith("graph-write"):
                        raise TransientError("lock wait (test)")
                    time.sleep(0.002)                          # a statement takes time, so the stop is seen
                    with lock:
                        ran.append(p["n"])
                    return type("R", (), {"consume": lambda self: None})()
            return fn(Tx())

    store = object.__new__(gs.GraphStore)
    store.driver = type("D", (), {"session": lambda self: Session()})()
    groups = [[("Q", {"kind": "busy" if i == 3 else "ok", "n": i})] for i in range(12)]
    assert store.write_groups("t", groups, 4) == (12, 1) and sorted(ran) == list(range(12))   # the refused one written again
    ran.clear()
    groups = [[("Q", {"kind": "broken" if i == 0 else "ok", "n": i})] for i in range(400)]
    with pytest.raises(ClientError):
        store.write_groups("t", groups, 1)
    assert ran == []                                           # one session: nothing after the fault
    with pytest.raises(ClientError):
        store.write_groups("t", groups, 4)
    assert len(ran) < 200                                      # the other sessions stopped instead of draining the queue


def test_a_value_that_is_not_a_number_is_a_missing_input_and_criticality_stays_in_range():
    from packages.risk.scoring import RiskInputs, score
    full = score(RiskInputs(cvss_score=9.8, epss=0.5, criticality=3, internet_exposed=True, control_gap=0.5))
    nan = score(RiskInputs(cvss_score=float("nan"), epss=0.5, criticality=3, internet_exposed=True, control_gap=0.5))
    assert "severity" in nan["missing_inputs"] and nan["score"] is not None and nan["score"] == nan["score"]
    assert nan["coverage"] < full["coverage"]
    low = score(RiskInputs(cvss_score=5.0, epss=0.5, criticality=0, internet_exposed=True, control_gap=0.5))
    high = score(RiskInputs(cvss_score=5.0, epss=0.5, criticality=9, internet_exposed=True, control_gap=0.5))
    assert 0 <= low["score"] <= high["score"] <= 100


def test_the_explanation_prints_a_small_epss_as_the_number_used():
    from packages.risk.scoring import RiskInputs, score
    text = score(RiskInputs(cvss_score=9.8, epss=0.004, criticality=3, internet_exposed=True, control_gap=0.5))["explanation"]
    assert "exploitability=0.0040" in text and "severity=0.98" in text
