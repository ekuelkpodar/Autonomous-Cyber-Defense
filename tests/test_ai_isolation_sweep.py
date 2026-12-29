"""Every AI read, asked by another tenant, shows nothing of the tenant that holds the records.

The list of reads is taken from the application's own routes, so a new AI read is covered the day it is added, or
this test fails until it is named here with the parameters it needs.
"""
import re

import pytest

from apps.api.main import app
from packages.core.db import rows
from tests.test_ai_containment import _body, _evidence
from tests.test_ai_governance import mode, seed

pytestmark = pytest.mark.security

# Reads that need a parameter to answer at all. The value is a query string; it names nothing of the other tenant.
NEEDS = {"/ai/rules/evaluate": "?hours=24", "/ai/memory/read": "?subject_ref=x&task_ref=y", "/ai/timeline": "?hours=24"}
# Reads that compare two stored records by id: with no id of this tenant's own there is nothing to ask.
BY_ID_ONLY = {"/ai/frameworks/versions/compare", "/ai/snapshots/compare"}
ROLES = ("analyst", "auditor", "approver", "tenant_admin")


def _reads() -> list[str]:
    paths = app.openapi()["paths"]
    return sorted(p.removeprefix("/api/v1") for p, v in paths.items() if "get" in v and "/ai/" in p and "{" not in p)


def _ask(t, path):
    """The first role that may read the path, so a 403 for one role does not pass for a clean answer."""
    last = None
    for role in ROLES:
        last = t.get(path + NEEDS.get(path, ""), role=role)
        if last.status_code != 403:
            return last
    return last


def test_no_ai_read_shows_another_tenants_records(tenant_a, tenant_b):
    seed(tenant_a)
    marker = "iso-marker-" + tenant_a.slug
    comp = {"external_id": marker, "comp_version": "1", "kind": "vector_index", "name": f"Index {marker} (synthetic)"}
    assert tenant_a.post("/ai/supply-chain/components", {"data_label": "synthetic", "components": [comp]}).status_code == 201
    said = {"category_id": "AIS-27", "owner": marker, "reason": f"Statement of {marker} for the test."}
    assert tenant_a.post("/ai/coverage/statements", said, role="approver").status_code == 201
    assert tenant_a.post("/ai/snapshots", {"label": marker}).status_code in (200, 201)

    # Everything that identifies a record of tenant A: its own id and slug, the marker, and the id of every row it holds.
    # Read on tenant A's own connection: the owner connection is under row-level security too and would see nothing.
    with tenant_a.conn() as c:
        tables = [r["table_name"] for r in rows(c, """SELECT c.table_name FROM information_schema.columns c
                                                      JOIN information_schema.columns i ON i.table_name = c.table_name AND i.column_name = 'id'
                                                      WHERE c.column_name = 'tenant_id' AND c.table_name LIKE 'ai\\_%' AND c.table_schema = 'public'
                                                        AND i.data_type = 'uuid' ORDER BY 1""")]
        ids, held = set(), 0
        for table in tables:
            got = [str(r["id"]) for r in rows(c, f"SELECT id FROM {table} LIMIT 5000")]  # noqa: S608 - names from the catalog
            held += bool(got)
            ids.update(got)
    assert held >= 10 and len(ids) >= 40, (held, len(ids))               # the sweep means something only if A holds records
    needles = [tenant_a.id, tenant_a.slug, marker]
    find_id = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

    reads = _reads()
    assert len(reads) >= 40 and "/ai/overview" in reads and "/ai/decisions" in reads
    answered = 0
    for path in reads:
        if path in BY_ID_ONLY:
            continue
        # The control: tenant A itself can read the path, so an empty answer for B is isolation and not a broken read.
        own = _ask(tenant_a, path)
        assert own.status_code == 200, (path, own.status_code, own.text[:200])
        other = _ask(tenant_b, path)
        assert other.status_code == 200, (path, other.status_code, other.text[:200])
        answered += 1
        for needle in needles:
            assert needle not in other.text, (path, needle)
        leaked = set(find_id.findall(other.text)) & ids
        assert not leaked, (path, sorted(leaked)[:3])
    assert answered == len(reads) - len(BY_ID_ONLY)
    # The sweep can see a record when it is there: tenant A's own answers hold the marker and its ids.
    assert marker in tenant_a.get("/ai/supply-chain").text and set(find_id.findall(tenant_a.get("/ai/decisions").text)) & ids


# ---- routes that name one record -------------------------------------------------------------------------------
STEP = {"expected_version": 1}
DECISION = {"decision": "approve", "expected_version": 1}
BODIES = {"/ai/containment/{containment_id}/decision": DECISION, "/ai/memory/revisions/{revision_id}/decision": DECISION,
          "/ai/memory/revisions/{revision_id}/revoke": DECISION, "/ai/reviews/{review_id}/decision": DECISION,
          "/ai/supply-chain/components/{component_id}/approval": {**DECISION, "digest_sha256": "c" * 64}}
# Not a tenant's record: a specialist is named from a fixed list. The proposal export names a plan, which is not an AI
# record and is not swept here.
NOT_SWEPT = {"/ai/specialists/{specialist_id}/run", "/ai/integrations/aegis-t2a/proposals/{plan_id}"}


def _fingerprint(t) -> dict:
    """Every AI row the tenant holds, as text, so that any change another tenant caused would show."""
    with t.conn() as c:
        tables = [r["table_name"] for r in rows(c, """SELECT table_name FROM information_schema.columns WHERE column_name = 'tenant_id'
                                                      AND table_name LIKE 'ai\\_%' AND table_schema = 'public' ORDER BY 1""")]
        return {table: rows(c, f"SELECT count(*) AS n, md5(coalesce(string_agg(x::text, '|' ORDER BY x::text), '')) AS h FROM {table} x")[0]  # noqa: S608
                for table in tables}


def test_no_ai_route_that_names_a_record_reaches_another_tenants_record(tenant_a, tenant_b):
    seed(tenant_a)
    comp = {"external_id": "iso-comp", "comp_version": "1", "kind": "model", "name": "Model (synthetic)", "digest_sha256": "c" * 64}
    assert tenant_a.post("/ai/supply-chain/components", {"data_label": "synthetic", "components": [comp]}).status_code == 201
    alert, sim = _evidence(tenant_a)                                         # a proposed containment, for the routes that name one
    with mode(tenant_a, "LOCAL_ENFORCE"):
        assert tenant_a.post("/ai/containment", _body(alert, sim)).status_code == 201
    with tenant_a.conn() as c:
        names = [r["table_name"] for r in rows(c, """SELECT c.table_name FROM information_schema.columns c
                                                     JOIN information_schema.columns i ON i.table_name = c.table_name AND i.column_name = 'id'
                                                     WHERE c.column_name = 'tenant_id' AND c.table_name LIKE 'ai\\_%' AND c.table_schema = 'public'
                                                       AND i.data_type = 'uuid' ORDER BY 1""")]
        ids = {table: [str(r["id"]) for r in rows(c, f"SELECT id FROM {table} ORDER BY id LIMIT 3")] for table in names}  # noqa: S608
        ids["alerts"] = [str(r["id"]) for r in rows(c, "SELECT id FROM alerts ORDER BY id LIMIT 3")]     # one route names an alert
        refs = {t: [r["external_id"] for r in rows(c, f"SELECT external_id FROM {t} ORDER BY 1 LIMIT 3")]  # noqa: S608
                for t in ("ai_destinations", "ai_documents", "ai_tools")}
    every_id = sorted({i for got in ids.values() for i in got})
    assert len(every_id) >= 25 and all(refs.values())
    before = _fingerprint(tenant_a)

    paths = app.openapi()["paths"]
    routes = sorted((p.removeprefix("/api/v1"), m) for p, v in paths.items() for m in v
                    if "/ai/" in p and p.count("{") == 1 and m in ("get", "post") and p.removeprefix("/api/v1") not in NOT_SWEPT)
    assert len(routes) >= 20
    asked = 0
    # In the enforcing mode, so that no route answers from its mode check before it looks the record up.
    with mode(tenant_b, "LOCAL_ENFORCE"):
        for path, method in routes:
            by_name = "{external_id}" in path
            values = sorted({r for got in refs.values() for r in got}) if by_name else every_id
            for value in values:
                url = path[:path.index("{")] + value + path[path.index("}") + 1:]
                for role in ("tenant_admin", "approver"):
                    r = tenant_b.get(url, role=role) if method == "get" else tenant_b.post(url, BODIES.get(path, STEP if "containment" in path else None), role=role)
                    asked += 1
                    # A record of another tenant does not exist for this one. A read by name may answer with an empty history.
                    if by_name and method == "get" and r.status_code == 200:
                        assert not any(i in r.text for i in every_id) and tenant_a.id not in r.text, (url, r.text[:200])
                        continue
                    assert r.status_code in (403, 404), (method, url, role, r.status_code, r.text[:200])
            # The control: the record's own tenant reaches at least one of these ids through the same read.
            if method == "get" and not by_name:
                assert any(tenant_a.get(path[:path.index("{")] + v + path[path.index("}") + 1:], role="tenant_admin").status_code == 200
                           for v in every_id), path
    assert asked > 1000
    assert _fingerprint(tenant_a) == before                                 # nothing tenant B sent changed a row of tenant A
    # The same scenario stored by tenant B uses the same names for its agents, tools, grants and requests. Names are a
    # tenant's own: tenant A's rows stay as they were, and tenant B's requests were decided on tenant B's records.
    out = seed(tenant_b)
    assert all(d["outcome"] == d["expected"] for d in out["decisions"]) and len(out["decisions"]) == 9
    assert _fingerprint(tenant_a) == before
    mine = _fingerprint(tenant_b)
    assert mine["ai_agents"]["n"] == before["ai_agents"]["n"] and mine["ai_agents"]["h"] != before["ai_agents"]["h"]
