"""Generated reads: no GET answers drawn parameters with a server error, or with a record of another tenant.

`tests/test_parameter_sweep.py` gives every query parameter values from a fixed list, one parameter at a time, under a path
that names no record. Here the path names a record the tenant holds (or one of another tenant), several parameters are set
together, and their values are drawn from the route's own declaration: mostly ones it accepts (inside the stated bounds, the
tenant's own ids and the names its reads show, another tenant's ids of the same kind), sometimes not.
"""
import json
import os

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from packages.core.db import rows
from tests.test_ai_governance import mode
from tests.test_body_properties import SPEC, _ids_by_table, _prepare, _typed
from tests.test_permission_sweep import _parts
from tests.test_reference_sweep import FIND_ID, _records

pytestmark = pytest.mark.security

# Not the auditor: the preparation sends a write to every route under ids the tenant holds, and one of them changes that
# user, which ends its session.
READERS = ("tenant_admin", "tenant_admin", "analyst", "approver")
ODD = st.one_of(st.text(max_size=30), st.sampled_from(["", "-1", "0", "999999999999999999999", "null", "%", "'", "a,b", "2026-13-45", "x\x00y"]))
GETS = [(path.removeprefix("/api/v1"), [p for p in v["get"].get("parameters", []) if p["in"] == "query"])
        for path, v in sorted(SPEC["paths"].items()) if "get" in v]
# Parameters whose name does not say which kind of record they take: the tables to draw their values from, by route.
KIND = {"/ai/snapshots/compare": "ai_snapshots", "/simulations/compare": "risk_scenarios", "/graph/paths": "assets", "/graph/impact": "assets",
        "/graph/neighborhood": "assets", "/graph/relies-on": "assets"}
_state: dict = {}


def _of_kind(path: str, pool: dict):
    """Ids of the kind the route compares or starts from: mostly the tenant's own, sometimes another tenant's, as an id or as
    a graph node key."""
    own = sorted({i for table, got in pool["by_table"].items() if KIND[path] in table for i in got}) or pool["ids"]
    other = sorted({i for table, got in pool["foreign"].items() if KIND[path] in table for i in got}) or pool["foreign_ids"]
    plain = st.one_of(*[st.sampled_from(own)] * 4, st.sampled_from(other), st.uuids().map(str))
    if KIND[path] != "assets":
        return plain
    # A graph read takes a node key. The tenant's own keys as its node list shows them, and keys built from ids of both tenants.
    return st.one_of(*[st.sampled_from(pool["node_keys"])] * 3, plain.map(lambda i: f"Asset:{i}"), plain)


def _as_query(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, list):
        return [_as_query(v) for v in value if not isinstance(v, list | dict)]
    return "" if value is None else json.dumps(value) if isinstance(value, dict) else str(value)


@pytest.fixture
def prepared(tenant_a, tenant_b):
    _state.clear()
    tenant_b.seed()
    _records(tenant_b)
    foreign = _ids_by_table(tenant_b)
    made = _prepare(tenant_a)
    tenant_a.drain()                                        # the graph is projected, so graph reads have nodes to start from
    nodes = [tenant_a.get("/graph/nodes", params={"label": label, "limit": 20}).json()["items"] for label in ("Asset", "BusinessService")]
    node_keys = sorted(n["node_key"] for got in nodes for n in got)
    assert len(node_keys) >= 5, node_keys
    by_table = _ids_by_table(tenant_a)                      # again: the preparation's own writes made more records
    ids = sorted({i for got in by_table.values() for i in got})
    live: dict = {}
    for path, _params in GETS:
        if "{" not in path:
            continue
        placeholder = path[path.index("{") + 1:path.index("}")]
        stem, first = placeholder.removesuffix("_id"), path.split("/")[1].replace("-", "_")
        ordered = [i for table in sorted(by_table, key=lambda x, a=first, b=stem: (x != a, x != b + "s", not x.endswith(b + "s"), b not in x, x))
                   for i in by_table[table]]
        by_name = [n for k in (placeholder, stem + "_ref", "id", "external_id", "ref", "key") for n in made["names"].get(k, [])
                   if "/" not in n and " " not in n and len(n) != 36]
        found = []
        for i in [*dict.fromkeys(ordered), *dict.fromkeys(by_name)]:
            r = tenant_a.client.get("/api/v1" + "".join(i if part.startswith("{") else part for part in _parts(path)), headers=tenant_a.h("tenant_admin"))
            assert r.status_code < 500, (path, r.status_code, r.text[:200])
            if r.status_code == 200:
                found.append(i)
            if len(found) == 3:
                break
        live[path] = found
    with tenant_b.conn() as c:
        foreign_set = {str(r["id"]) for table in foreign for r in rows(c, f"SELECT id FROM {table} LIMIT 5000")}  # noqa: S608
    _state.update(node_keys=node_keys, ids=ids, by_table=by_table, names=made["names"], foreign=foreign, live=live, foreign_set=foreign_set,
                  foreign_ids=sorted({i for got in foreign.values() for i in got}), other=tenant_b.id, codes={}, answered=set(), with_params=0)


# The suite draws the same 2,000 reads every time. ACIP_READ_EXAMPLES=20000 draws that many at random instead (a hunt).
HUNT = int(os.environ.get("ACIP_READ_EXAMPLES", "0"))


@settings(max_examples=HUNT or 2000, deadline=None, derandomize=not HUNT, suppress_health_check=list(HealthCheck), database=None)
@given(st.data())
def test_no_read_answers_drawn_parameters_with_a_server_error_or_another_tenants_record(tenant_a, prepared, data):
    path, declared = data.draw(st.sampled_from(GETS), label="route")
    pool = {k: _state[k] for k in ("ids", "by_table", "names", "foreign", "foreign_ids", "node_keys")}
    in_path = st.one_of(*[st.sampled_from(_state["live"].get(path) or _state["ids"])] * 4, st.sampled_from(_state["foreign_ids"]), st.uuids().map(str))
    url = "/api/v1" + "".join(data.draw(in_path, label="path id") if part.startswith("{") else part for part in _parts(path))
    params = {}
    for p in declared:
        if p.get("required") or data.draw(st.sampled_from((True, False, False)), label=f"send {p['name']}"):
            odd = data.draw(st.sampled_from(range(10)), label="outside the declaration") == 0
            takes_record = path in KIND and p["name"] in ("a", "b", "from", "to", "node_key")
            typed = _of_kind(path, pool) if takes_record else _typed(SPEC, p.get("schema", {}), pool, 1, p["name"]).map(_as_query)
            params[p["name"]] = data.draw(ODD if odd else typed, label=p["name"])
    role = data.draw(st.sampled_from(READERS), label="role")
    with mode(tenant_a, data.draw(st.sampled_from(["OBSERVE", "LOCAL_ENFORCE"]), label="mode")):
        r = tenant_a.client.get(url, headers=tenant_a.h(role), params=params)
    assert r.status_code < 500, (path, params, role, r.status_code, r.text[:300])
    assert r.status_code != 401, path
    shown = (set(FIND_ID.findall(r.text)) & _state["foreign_set"]) - set(FIND_ID.findall(json.dumps(params) + url))
    assert not shown, (path, params, sorted(shown)[:3], r.text[:300])
    assert _state["other"] not in r.text, (path, params)
    _state["codes"][r.status_code] = _state["codes"].get(r.status_code, 0) + 1
    _state["with_params"] += bool(params) and r.status_code == 200
    if r.status_code == 200:
        _state["answered"].add(path)


def test_the_drawn_reads_were_answered():
    """Runs after the test above and reads its tally: reads that were only refused would prove little."""
    if not _state:
        pytest.skip("the generated test did not run in this session")
    if os.environ.get("TALLY"):
        open(os.environ["TALLY"], "w").write(json.dumps({"codes": _state["codes"], "unanswered": sorted({p for p, _ in GETS} - _state["answered"])}))
    assert sum(_state["codes"].values()) >= 1500 and _state["codes"].get(200, 0) >= 800, _state["codes"]
    assert _state["with_params"] >= 300 and len(_state["answered"]) >= 100, (_state["with_params"], len(_state["answered"]), len(GETS))
