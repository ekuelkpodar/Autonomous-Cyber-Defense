"""Generated request bodies: no write route answers one with a server error.

`tests/test_parameter_sweep.py` replaces one field of a smallest body with values from a fixed list, under a path that names
no record, so many handlers stop at "not found" or at the contract. Here the path names a record the tenant holds, and the
body is drawn from the route's own schema: mostly values the contract accepts (long text, extremes inside the stated bounds,
the tenant's own ids and names, optional fields present or absent), sometimes one it does not. What is judged is only that
the answer is the write or a refusal. Whether a refusal is the right one is the business of each route's own tests.
"""
import copy
import json
import os
import pathlib
import re
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from apps.api.main import app
from packages.aigov import demo
from packages.connectors.feeds import get_connector, sync_feed
from packages.core.db import rows
from tests.test_ai_cloud import AWS
from tests.test_ai_containment import _body
from tests.test_ai_data import COMP, DOCS, MEM
from tests.test_ai_governance import mode
from tests.test_ai_mappings import M as MAPPING
from tests.test_machine_credentials import public
from tests.test_permission_sweep import _minimal_body, _parts
from tests.test_reference_sweep import FIND_ID, _holds, _records, _tables

pytestmark = pytest.mark.security

FIXTURES = pathlib.Path(__file__).parent.parent / "fixtures/synthetic"
WRITES = ("post", "put", "patch", "delete")
# Not drawn: the first ends the session the test itself uses, the second needs no session, the two machine routes take a
# signature over the exact bytes (tests/test_ai_machine.py sends them hostile bodies).
SKIP = {("post", "/auth/revoke-tokens"), ("post", "/auth/dev-login"), ("post", "/ai/events/signed-batches"), ("post", "/ai/decisions/signed")}
ROLES_USED = ("tenant_admin", "analyst", "approver")
NAMES = ("dispatch-assistant", "load-board", "broker-known", "grant-01", "run-42", "load-record-17", "synthetic", "x")
TEXT = st.one_of(st.sampled_from(NAMES), st.text(max_size=40),
                 st.text(alphabet=st.characters(codec="utf-8", categories=("L", "N", "P", "Z", "Cc", "Cf", "Mn")), max_size=300))
WILD = st.one_of(st.none(), st.booleans(), st.integers(-2 ** 70, 2 ** 70), st.floats(allow_nan=False, allow_infinity=False), st.text(max_size=20),
                 st.lists(st.none() | st.integers() | st.text(max_size=5), max_size=3), st.dictionaries(st.text(max_size=5), st.integers(), max_size=2))


def _value(spec: dict, s: dict, pool: dict, depth: int = 0, name: str = ""):
    """A strategy for values a body schema describes. ``pool`` holds the tenant's own record ids ("ids") and, by field name,
    the names its own reads show, so that a field which names a record mostly names one that exists."""
    return _typed(spec, s, pool, depth, name)


def _typed(spec: dict, s: dict, pool: dict, depth: int, name: str):
    ids = pool["ids"]
    if "$ref" in s:
        return _typed(spec, spec["components"]["schemas"][s["$ref"].rsplit("/", 1)[1]], pool, depth + 1, name)
    for key in ("anyOf", "oneOf", "allOf"):
        if key in s:
            return st.one_of(*[_typed(spec, x, pool, depth + 1, name) for x in s[key]])
    if "const" in s:
        return st.just(s["const"])
    if "enum" in s:
        return st.sampled_from(s["enum"])
    kind = s.get("type")
    if kind == "null":
        return st.none()
    if kind == "boolean":
        return st.booleans()
    if kind == "integer":
        low, high = s.get("minimum", s.get("exclusiveMinimum", -2 ** 63)), s.get("maximum", s.get("exclusiveMaximum", 2 ** 63))
        low, high = int(low) + ("exclusiveMinimum" in s), int(high) - ("exclusiveMaximum" in s)
        return st.one_of(st.sampled_from([low, high, *(n for n in (0, 1) if low <= n <= high)]), st.integers(low, high))
    if kind == "number":
        low, high = s.get("minimum", s.get("exclusiveMinimum", -1e300)), s.get("maximum", s.get("exclusiveMaximum", 1e300))
        return st.one_of(st.sampled_from([low, high, *(n for n in (0, 0.5) if low <= n <= high)]), st.floats(float(low), float(high), allow_nan=False))
    if kind == "string":
        if s.get("format") == "uuid" or s.get("pattern", "").startswith("^[0-9a-fA-F]{8}-"):
            # A field named for a kind of record mostly gets a record of that kind ("evidence_id": the tenant's evidence).
            stem = name.removesuffix("_ids").removesuffix("_id").removeprefix("reviewed_").removeprefix("target_").removeprefix("supporting_")
            fitting = sorted({i for table, got in pool["by_table"].items() if stem and stem in table for i in got})
            # One draw in six or so is the same kind of record of another tenant: it must be answered like an id nobody holds.
            foreign = sorted({i for table, got in pool["foreign"].items() if stem and stem in table for i in got}) or pool["foreign_ids"]
            return st.one_of(*[st.sampled_from(fitting)] * (3 if fitting else 0), st.sampled_from(ids), st.sampled_from(foreign), st.uuids().map(str))
        if s.get("format") == "date-time":
            # The contracts accept the years 1970 to 2200: mostly inside, at the edges, and sometimes outside.
            inside = st.datetimes(datetime(1970, 1, 1), datetime(2199, 12, 31)).map(lambda d: d.isoformat() + "Z")
            return st.one_of(inside, inside, inside, st.sampled_from(["1970-01-01T00:00:00Z", "2199-12-31T23:59:59Z", "0001-01-01T00:00:00Z",
                                                                      "9999-12-31T23:59:59Z", "2026-12-30T10:00:00+14:00"]))
        if s.get("format") == "date":
            return st.dates().map(str)
        limit = s.get("maxLength")
        seen = [n for n in pool["names"].get(name, []) if len(n) <= (limit or 10 ** 6) and (not s.get("pattern") or re.fullmatch(s["pattern"], n))]
        if seen:                                   # two times in three a name this tenant's reads show under the same field name
            rest = _typed(spec, s, {**pool, "names": {}}, depth, name)
            return st.one_of(st.sampled_from(seen), st.sampled_from(seen), rest)
        if s.get("pattern"):
            fits = st.from_regex(s["pattern"], fullmatch=True).filter(lambda t: len(t) <= (limit or 10 ** 6) and len(t) >= s.get("minLength", 0))
            known = [n for n in NAMES if re.fullmatch(s["pattern"], n) and len(n) <= (limit or 10 ** 6)]
            return st.one_of(st.sampled_from(known), fits) if known else fits
        if s.get("minLength"):
            return st.one_of(st.sampled_from(NAMES), TEXT.map(lambda t: (t + "x" * s["minLength"])[:limit]))
        return TEXT if limit is None else st.one_of(TEXT.map(lambda t: t[:limit]), st.just("a" * limit), st.just("é" * limit))
    if kind == "array":
        return st.lists(_value(spec, s.get("items", {}), pool, depth + 1, name), min_size=s.get("minItems", 0), max_size=min(s.get("maxItems", 3), 3) or 1)
    if kind == "object" and depth < 7:
        props, required = s.get("properties", {}), set(s.get("required", []))
        return st.fixed_dictionaries({k: _value(spec, v, pool, depth + 1, k) for k, v in props.items() if k in required},
                                     optional={k: _value(spec, v, pool, depth + 1, k) for k, v in props.items() if k not in required})
    return WILD


def _props(spec: dict, s: dict) -> dict:
    while "$ref" in s:
        s = spec["components"]["schemas"][s["$ref"].rsplit("/", 1)[1]]
    return s.get("properties", {})


def _routes(spec):
    for path, v in sorted(spec["paths"].items()):
        for verb in v:
            short = path.removeprefix("/api/v1")
            if verb in WRITES and (verb, short) not in SKIP:
                yield verb, short, v[verb].get("requestBody", {}).get("content", {}).get("application/json", {}).get("schema")


SPEC = app.openapi()
ROUTES = list(_routes(SPEC))
_state: dict = {}


def _ids_by_table(t) -> dict:
    with t.conn() as c:
        tables = [r["table_name"] for r in rows(c, """SELECT table_name FROM information_schema.columns WHERE column_name = 'id' AND data_type = 'uuid'
                                                      AND table_schema = 'public' AND table_name = ANY(:t)""", t=_tables(t))]
        callers = {t.users[r] for r in ROLES_USED}
        return {table: [str(r["id"]) for r in rows(c, f"SELECT id FROM {table} ORDER BY id LIMIT 2") if str(r["id"]) not in callers]  # noqa: S608
                for table in tables}


def _prepare(t) -> dict:
    """Once per test: records of many kinds, and for every route with a record in its path, the ids of this tenant under
    which the route does not answer "not found" for a smallest body (so the drawn bodies reach the handler)."""
    t.seed()
    made = _records(t)
    soon = (datetime.now(UTC) + timedelta(days=30)).isoformat()
    with mode(t, "LOCAL_ENFORCE"):
        more = [("/ai/documents", DOCS, "tenant_admin"), ("/ai/memory/proposals", MEM, "analyst"),
                ("/ai/supply-chain/components", {"data_label": "synthetic", "components": [COMP]}, "tenant_admin"),
                ("/ai/coverage/mappings", MAPPING, "analyst"),
                (f"/controls/{made['control']}/exceptions", {"reason": "Synthetic: exercise postponed to next quarter.", "expires_at": soon}, "tenant_admin"),
                (f"/controls/{made['control']}/evidence", {"evidence_id": made["evidence"], "result": "pass"}, "analyst"),
                ("/ai/containment", _body(made["alert"], made["simulation"]), "analyst"),
                ("/plans", {"incident_id": made["incident"], "action_type": "isolate_endpoint", "target_asset_ids": [made["asset"]],
                            "rationale": "Synthetic plan for the generated sweep.", "expected_outcome": "Synthetic outcome.", "rollback_description": "Synthetic: nothing to undo.",
                            "idempotency_key": f"gen-{uuid.uuid4()}"}, "analyst")]
        with t.conn() as c:
            for feed in ("mitre-attack", "mitre-d3fend"):
                sync_feed(c, t.id, get_connector(feed))
        cm = t.get("/techniques/T1110").json()["countermeasures"][0]["external_id"]
        more += [("/ai/cloud/exports", {"format": "aws-tagging", "data_label": "synthetic", "document": AWS,
                                        "exported_at": (datetime.now(UTC) - timedelta(days=1)).isoformat()}, "analyst"),
                 ("/machine-credentials", {"name": "collector (synthetic)", "public_key": public(Ed25519PrivateKey.generate())}, "tenant_admin"),
                 ("/product-aliases", {"match_product": "Synthetic Tool", "cpe_vendor": "testvendor", "cpe_product": "testproduct"}, "analyst"),
                 (f"/controls/{made['control']}/countermeasures", {"countermeasure": cm}, "analyst"),
                 ("/simulations/outage", {"name": "synthetic run", "asset_failure_probability": 0.1, "trials": 50, "seed": 1}, "analyst"),
                 ("/simulations/outage", {"name": "synthetic run 2", "asset_failure_probability": 0.2, "trials": 50, "seed": 2}, "analyst"),
                 ("/ai/snapshots", {"label": "synthetic snapshot"}, "analyst"), ("/ai/snapshots", {"label": "synthetic snapshot 2"}, "analyst"),
                 ("/exports", {"incident_id": made["incident"]}, "analyst"), ("/ai/exports", {"days": 1}, "auditor"),
                 ("/semantic/validations", {}, "analyst"),
                 ("/detection-rules/auth-failure-burst/proposals",
                  {"threshold": 3, "window_seconds": 600, "rationale": "Synthetic: three failures in ten minutes are missed today."}, "analyst")]
        refused = [(path, r.status_code, r.text[:200]) for path, body, role in more if (r := t.post(path, body, role=role)).status_code not in (200, 201, 202)]
    assert refused == [], refused
    with t.conn() as c:
        agent = str(rows(c, "SELECT id FROM ai_agents ORDER BY external_id LIMIT 1")[0]["id"])
        resource = str(rows(c, "SELECT id FROM ai_cloud_resources ORDER BY id LIMIT 1")[0]["id"])
    link = {"resource_id": resource, "agent_id": agent, "relation": "runs_on"}
    linked = t.post("/ai/cloud/links", link)
    assert linked.status_code in (200, 201), linked.text[:300]
    # Bodies these routes accepted, by route: half of the draws for such a route start from one and redraw a field or two.
    bases: dict = {("post", "/ai/cloud/links"): [link], ("post", "/ai/decisions"): [b for _case, b, _expected in demo.proposals()],
                   ("post", "/ai/events/batches"): [{"events": json.loads(json.dumps(demo.events(datetime.now(UTC))[:3], default=str))}],
                   ("post", "/ai/simulations"): [{"scenario": {"kind": "paused_agent", "ref": "dispatch-assistant"}},
                                                 {"scenario": {"kind": "agent_tool_unavailable", "ref": "load-board", "agent_ref": "dispatch-assistant"}}],
                   ("post", "/evidence"): [{"content_text": "synthetic evidence", "classification": "synthetic", "description": "synthetic evidence",
                                            "valid_until": "2099-01-01T00:00:00Z"}],
                   ("post", "/incidents"): [{"title": "Synthetic: generated", "severity": "low", "alert_ids": [made["alert"]]}],
                   ("post", "/ai/coverage/mappings/review"): [{**MAPPING, "decision": "accepted", "reason": "Agreed after reading both entries."}],
                   ("post", "/ai/coverage/mappings/withdraw"): [{**MAPPING, "reason": "The category list changed for us."}],
                   ("post", "/ai/frameworks/links/review"): [{"rule": "AI-04", "framework": "owasp-llm-2025", "item": "LLM02:2025", "decision": "accepted",
                                                              "reason": "The rule's condition is the disclosure case this item names."}],
                   ("post", "/ai/memory/restore"): [{"subject_ref": MEM["subject_ref"], "task_ref": MEM["task_ref"], "memory_key": MEM["memory_key"],
                                                     "to_revision": 1}],
                   ("post", "/ai/supply-chain/ml-bom"): [{"data_label": "synthetic", "document": json.loads((FIXTURES / "demo_ml_bom.cdx.json").read_text())}],
                   ("post", "/ai/supply-chain/spdx-ai"): [{"data_label": "synthetic", "document": json.loads((FIXTURES / "demo_ai_bom.spdx3.json").read_text())}],
                   ("post", "/agent-runs"): [{"task_type": "alert_triage", "alert_id": made["alert"]},
                                             {"task_type": "incident_summary", "incident_id": made["incident"]}]}
    for path, body, _role in more:
        template = path.replace(made["control"], "{control_id}").replace("auth-failure-burst", "{rule_id}")
        bases.setdefault(("post", template), []).append(body)
    by_table = _ids_by_table(t)
    ids = sorted({i for got in by_table.values() for i in got})
    names: dict = {}

    def collect(x, key=""):
        if isinstance(x, dict):
            for k, v in x.items():
                collect(v, k)
        elif isinstance(x, list):
            for v in x[:40]:
                collect(v, key)
        elif isinstance(x, str) and 0 < len(x) <= 80 and key:
            names.setdefault(key, set()).add(x)

    for path, v in sorted(SPEC["paths"].items()):
        if "get" in v and "{" not in path:
            r = t.client.get(path, headers=t.h("tenant_admin"))
            if r.status_code == 200 and r.headers.get("content-type", "").startswith("application/json"):
                collect(r.json())
    names = {k: sorted(v)[:60] for k, v in names.items()}
    live: dict = {}
    for verb, path, _schema in ROUTES:
        if "{" not in path:
            continue
        found = []
        placeholder = path[path.index("{") + 1:path.index("}")]
        by_name = [n for k in (placeholder, placeholder.removesuffix("_id") + "_ref", "id", "external_id", "ref") for n in names.get(k, [])
                   if "/" not in n and " " not in n and len(n) != 36]
        # Records of the kind the path names come first: a refusal at the contract says nothing about the id, so the order
        # decides which ids are kept when the smallest body is refused before the record is looked up.
        stem, first = placeholder.removesuffix("_id"), path.split("/")[1].replace("-", "_")
        ordered = [i for table in sorted(by_table, key=lambda x, a=first, b=stem: (x != a, x != b + "s", not x.endswith(b + "s"), b not in x, x))
                   for i in by_table[table]]
        for i in [*dict.fromkeys(ordered), *dict.fromkeys(by_name)]:
            url = "/api/v1" + "".join(i if part.startswith("{") else part for part in _parts(path))
            r = t.client.request(verb.upper(), url, headers=t.h("tenant_admin"), json=_minimal_body(SPEC, verb, path))
            assert r.status_code < 500, (verb, path, r.status_code, r.text[:200])
            if r.status_code != 404:
                found.append(i)
            if len(found) == 3:
                break
        live[(verb, path)] = found
    return {"bases": bases, "ids": ids, "by_table": by_table, "names": names, "live": live, "sent": 0, "by_class": {2: 0, 4: 0}, "reached": set(), "not_found": 0, "codes": {}, "per": {}}


@pytest.fixture
def prepared(tenant_a, tenant_b):
    """Once for all the drawn examples of the test (a fixture of a generated test is set up once). Tenant B holds the same
    kinds of record; its ids are drawn into tenant A's bodies, and afterwards no row of tenant A may name one."""
    _state.clear()
    tenant_b.seed()
    _records(tenant_b)
    foreign = _ids_by_table(tenant_b)
    _state.update(_prepare(tenant_a), foreign=foreign, foreign_ids=sorted({i for got in foreign.values() for i in got}), other_tenant=tenant_b.id)
    with tenant_b.conn() as c:                    # every id tenant B holds, not only the ones drawn
        _state["foreign_set"] = {str(r["id"]) for table in foreign for r in rows(c, f"SELECT id FROM {table} LIMIT 5000")}  # noqa: S608
    yield
    _state["holds"] = _holds(tenant_a, _tables(tenant_a), _state["foreign_ids"])


# The suite draws the same 2,400 requests every time. ACIP_BODY_EXAMPLES=20000 draws that many at random instead (a hunt, not a check).
HUNT = int(os.environ.get("ACIP_BODY_EXAMPLES", "0"))


@settings(max_examples=HUNT or 2400, deadline=None, derandomize=not HUNT, suppress_health_check=list(HealthCheck), database=None)
@given(st.data())
def test_no_write_answers_a_body_drawn_from_its_own_schema_with_a_server_error(tenant_a, prepared, data):
    verb, path, schema = data.draw(st.sampled_from(ROUTES), label="route")
    ids = _state["ids"]
    known = _state["live"].get((verb, path)) or ids
    url = "/api/v1" + "".join(data.draw(st.sampled_from(known), label="path id") if part.startswith("{") else part for part in _parts(path))
    pool = {"ids": ids, "by_table": _state["by_table"], "names": _state["names"], "foreign": _state["foreign"], "foreign_ids": _state["foreign_ids"]}
    known_bodies = _state["bases"].get((verb, path))
    if known_bodies and schema and data.draw(st.sampled_from((True, True, False)), label="from a body the route accepted"):
        body = copy.deepcopy(data.draw(st.sampled_from(known_bodies), label="base"))
        props = _props(SPEC, schema)
        for key in data.draw(st.lists(st.sampled_from(sorted(props)), max_size=2, unique=True), label="fields redrawn"):
            body[key] = data.draw(_value(SPEC, props[key], pool, 1, key), label=key)
    else:
        body = data.draw(_value(SPEC, schema, pool), label="body") if schema else None
    if isinstance(body, dict) and body and data.draw(st.sampled_from(range(12)), label="one field outside the contract") == 0:
        body[data.draw(st.sampled_from(sorted(body)), label="field")] = data.draw(WILD, label="value")
    role = data.draw(st.sampled_from(("tenant_admin", "tenant_admin", "tenant_admin", *ROLES_USED)), label="role")
    if isinstance(body, dict) and "idempotency_key" in body and data.draw(st.booleans(), label="new key"):
        body["idempotency_key"] = f"gen-{uuid.uuid4()}"
    with mode(tenant_a, data.draw(st.sampled_from(["OBSERVE", "SHADOW", "LOCAL_ENFORCE"]), label="mode")):
        r = tenant_a.client.request(verb.upper(), url, headers=tenant_a.h(role), json=body)
    assert r.status_code < 500, (verb, path, role, r.status_code, r.text[:300])
    assert r.status_code != 401, (verb, path)                  # the test stayed signed in
    # No answer shows an id of the other tenant, except one the request itself sent (an error may repeat what was asked).
    shown = (set(FIND_ID.findall(r.text)) & _state["foreign_set"]) - set(FIND_ID.findall(json.dumps(body, default=str) + url))
    assert not shown, (verb, path, sorted(shown)[:3], r.text[:300])
    assert _state["other_tenant"] not in r.text, (verb, path)
    _state["sent"] += 1
    _state["by_class"][r.status_code // 100] = _state["by_class"].get(r.status_code // 100, 0) + 1
    _state["not_found"] += r.status_code == 404
    _state["codes"][r.status_code] = _state["codes"].get(r.status_code, 0) + 1
    per = _state["per"].setdefault((verb, path), {})
    per[r.status_code] = per.get(r.status_code, 0) + 1
    if r.status_code == 422:
        try:
            why = r.json()["error"]
            why = str(why.get("details") or why.get("message"))[:160]
        except Exception:  # noqa: BLE001
            why = r.text[:160]
        _state.setdefault("why", {}).setdefault(f"{verb} {path}", []).append(why)
    if r.status_code not in (403, 404, 422):
        _state["reached"].add((verb, path))


def test_the_drawn_bodies_reached_the_handlers():
    """Runs after the test above (same file, in order) and reads its tally: a sweep that only met refusals proves little."""
    if not _state:
        pytest.skip("the generated test did not run in this session")
    if os.environ.get("TALLY"):
        open(os.environ["TALLY"], "w").write(json.dumps({"codes": _state["codes"], "per": {f"{v} {p}": c for (v, p), c in sorted(_state["per"].items())}, "why": _state.get("why", {})}, indent=1))
    assert _state["sent"] >= 1000
    # Ids of another tenant were among the drawn values. None is kept in a row of this tenant (a plan keeps what it was asked
    # for as text, see AS_ASKED in the reference sweep).
    assert len(_state["foreign_ids"]) >= 25 and _state["holds"] == [], _state["holds"]
    assert _state["by_class"][2] >= 100, _state["by_class"]
    assert len(_state["reached"]) >= 65, (len(_state["reached"]), len(ROUTES))
