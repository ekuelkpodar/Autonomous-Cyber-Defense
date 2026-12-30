"""No write route lets one tenant use another tenant's record: its id sent in a body or in a path is not found.

Tenant B sends every write the application declares, once for each field that takes a record id and each kind of record
tenant A holds, with tenant A's id in that field, and then with it in the path. Afterwards tenant A's rows are as they
were, and no row of tenant B names a record of tenant A. The routes and fields are read from the application, so a new
route or field is covered the day it is added.
"""
import json
import pathlib
import re
import uuid

import pytest

from apps.api.main import app
from packages.core.db import rows
from packages.policy.engine import authorize
from tests.conftest import ROLES
from tests.test_ai_containment import _body, _evidence
from tests.test_ai_governance import mode, seed
from tests.test_permission_sweep import _fill, _handlers, _parts

pytestmark = pytest.mark.security

WRITES = ("post", "put", "patch", "delete")
# Columns that keep what a requester asked for, as asked, when the record it names was not found in the tenant: a plan is
# stored as invalid with its request (it is "never silently dropped"), and no foreign key or read follows these values.
AS_ASKED = {("action_plans", "provenance"), ("action_plans", "target_asset_ids"), ("action_plans", "supporting_evidence_ids"),
            ("action_plans", "simulation_run_ids")}
# Not swept: they end the session the sweep itself uses, or take no tenant record.
SKIP = {("post", "/auth/revoke-tokens"), ("post", "/auth/dev-login")}


def _is_id(name: str, s: dict) -> bool:
    # Only fields declared as a record id. A request id, a run id or an external id is a name the sender chose: two tenants
    # may use the same one (the AI isolation sweep covers names).
    return s.get("type") == "string" and (s.get("format") == "uuid" or s.get("pattern", "").startswith("^[0-9a-fA-F]{8}-"))


def _deref(spec: dict, s: dict) -> dict:
    while True:
        if "$ref" in s:
            s = spec["components"]["schemas"][s["$ref"].rsplit("/", 1)[1]]
        elif any(k in s for k in ("anyOf", "oneOf", "allOf")):
            options = next(s[k] for k in ("anyOf", "oneOf", "allOf") if k in s)
            s = next((x for x in options if x.get("type") != "null"), options[0])
        else:
            return s


def _id_fields(spec: dict, s: dict, name: str = "", depth: int = 0):
    """Paths (keys, with "*" for an item of a list) of every field of a body schema that takes a record id, optional ones too."""
    s = _deref(spec, s)
    if depth > 6:
        return
    if _is_id(name, s):
        yield ()
    elif s.get("type") == "object":
        for key, sub in s.get("properties", {}).items():
            for path in _id_fields(spec, sub, key, depth + 1):
                yield (key, *path)
    elif s.get("type") == "array":
        for path in _id_fields(spec, s.get("items", {}), name, depth + 1):
            yield ("*", *path)


def _with(spec: dict, s: dict, path: tuple, value: str):
    """The smallest body the schema describes that also holds ``value`` at ``path``."""
    s = _deref(spec, s)
    if not path:
        return value
    if path[0] == "*":
        return [_with(spec, s.get("items", {}), path[1:], value)]
    body = _fill(spec, s, 0)
    body[path[0]] = _with(spec, s["properties"][path[0]], path[1:], value)
    if "idempotency_key" in body:               # a new request each time, or only the first would be looked at
        body["idempotency_key"] = f"sweep-{uuid.uuid4()}"
    return body


def _snapshot(t, tables) -> dict:
    with t.conn() as c:
        return {table: rows(c, f"SELECT count(*) AS n, md5(coalesce(string_agg(x::text, '|' ORDER BY x::text), '')) AS h FROM {table} x")[0]  # noqa: S608
                for table in tables}


def _tables(t) -> list[str]:
    with t.conn() as c:
        return [r["table_name"] for r in rows(c, """SELECT c.table_name FROM information_schema.columns c
                                                    JOIN information_schema.tables t USING (table_schema, table_name)
                                                    WHERE c.column_name = 'tenant_id' AND c.table_schema = 'public'
                                                      AND t.table_type = 'BASE TABLE' ORDER BY 1""")]


def _holds(t, tables, ids) -> list:
    """Columns of this tenant's rows that name one of the ids: in a column of ids, or inside any other column. The audit log
    is left out of the second kind: an entry about a refused request names the id that was asked for."""
    holds = []
    with t.conn() as c:
        columns = rows(c, """SELECT table_name, column_name, udt_name FROM information_schema.columns
                             WHERE table_schema = 'public' AND table_name = ANY(:t) AND column_name <> 'tenant_id' ORDER BY 1, 2""", t=tables)
        for col in columns:
            table, name = col["table_name"], col["column_name"]
            if col["udt_name"] == "uuid":
                n = rows(c, f'SELECT count(*) AS n FROM {table} WHERE "{name}" = ANY(CAST(:i AS uuid[]))', i=ids)[0]["n"]  # noqa: S608
            elif table == "audit_log" or (table, name) in AS_ASKED:
                continue
            else:
                # A queued projection names the ids a stored plan asked for (see AS_ASKED). The worker reads them on this
                # tenant's connection and the graph store binds the tenant on every pattern, so it finds nothing for them.
                rest = " AND topic <> 'graph.project'" if (table, name) == ("outbox", "payload") else ""
                n = rows(c, f'SELECT count(*) AS n FROM {table} WHERE "{name}"::text ~ :p{rest}', p="|".join(ids))[0]["n"]  # noqa: S608
            if n:
                holds.append((table, name, n))
    return holds


def test_no_write_accepts_a_record_of_another_tenant_in_its_body_or_its_path(tenant_a, tenant_b):
    seed(tenant_a)
    alert, sim = _evidence(tenant_a)
    with mode(tenant_a, "LOCAL_ENFORCE"):
        assert tenant_a.post("/ai/containment", _body(alert, sim)).status_code == 201
    incident = tenant_a.post("/incidents", {"title": "Synthetic: reference sweep", "severity": "low", "alert_ids": [alert]})
    assert incident.status_code == 201
    seed(tenant_b)                                           # tenant B holds the same kinds of record, under the same names
    tables = _tables(tenant_a)
    with tenant_a.conn() as c:
        with_id = [r["table_name"] for r in rows(c, """SELECT table_name FROM information_schema.columns WHERE column_name = 'id'
                                                       AND data_type = 'uuid' AND table_schema = 'public' AND table_name = ANY(:t)""", t=tables)]
        theirs = {table: [str(r["id"]) for r in rows(c, f"SELECT id FROM {table} ORDER BY id LIMIT 1")] for table in with_id}  # noqa: S608
        theirs["incidents"] = [incident.json()["id"]]
    ids = sorted({i for got in theirs.values() for i in got})
    assert len(ids) >= 25 and incident.json()["id"] in ids   # one record of each kind tenant A holds
    before = _snapshot(tenant_a, tables)

    spec = app.openapi()
    perms = {(verb, path): perm for verb, path, perm in _handlers()}
    sent = in_body = in_path = accepted = 0
    fields = set()
    with mode(tenant_b, "LOCAL_ENFORCE"):                    # so that no route answers from its mode check before it looks a record up
        for full, item in sorted(spec["paths"].items()):
            path = full.removeprefix("/api/v1")
            for verb in WRITES:
                if verb not in item or (verb, path) in SKIP:
                    continue
                perm = perms.get((verb, path))
                role = next((r for r in ROLES if perm and authorize(r, perm).allow), "tenant_admin")
                try:
                    schema = item[verb]["requestBody"]["content"]["application/json"]["schema"]
                except KeyError:
                    schema = None
                query = {q["name"]: "x" for q in item[verb].get("parameters", []) if q["in"] == "query" and q.get("required")}
                own = "/api/v1" + "".join(str(uuid.uuid4()) if part.startswith("{") else part for part in _parts(path))
                # 1. Tenant A's id in each body field that takes a record id.
                for where in (sorted(set(_id_fields(spec, schema))) if schema else []):
                    fields.add((verb, path, where))
                    for i in ids:
                        r = tenant_b.client.request(verb.upper(), own, headers=tenant_b.h(role), json=_with(spec, schema, where, i), params=query)
                        sent += 1
                        in_body += 1
                        assert r.status_code < 500, (verb, path, where, r.status_code, r.text[:200])
                        accepted += r.status_code < 300
                        # The one write that stores a request naming a record it did not find: a plan, kept as invalid or denied.
                        if r.status_code < 300:
                            assert (verb, path) == ("post", "/plans") and r.json()["state"] in ("INVALID", "DENIED"), (verb, path, where, r.text[:200])
                            assert r.json()["incident_id"] is None
                        assert tenant_a.id not in r.text, (verb, path, where, r.text[:200])
                # 2. Tenant A's id in the path, with the smallest body the route takes.
                if "{" in path and "external_id}" not in path:
                    body = _fill(spec, _deref(spec, schema), 0) if schema else None
                    for i in ids:
                        url = "/api/v1" + "".join(i if part.startswith("{") else part for part in _parts(path))
                        r = tenant_b.client.request(verb.upper(), url, headers=tenant_b.h(role), json=body, params=query)
                        sent += 1
                        in_path += 1
                        assert r.status_code in (400, 401, 403, 404, 405, 409, 422), (verb, path, r.status_code, r.text[:200])
    assert len(fields) >= 20 and in_body > 500 and in_path > 500, (len(fields), in_body, in_path)
    # Nothing tenant B sent changed a row of tenant A, in any table.
    assert _snapshot(tenant_a, tables) == before
    # And no row of tenant B names a record of tenant A: not in a column of ids, and not inside any other column either.
    holds = _holds(tenant_b, tables, ids)
    assert holds == [], holds
    with tenant_a.conn() as c:                               # tenant A's incident got no timeline row from anyone else
        assert rows(c, "SELECT count(*) AS n FROM incident_timeline WHERE kind = 'plan'")[0]["n"] == 0
    print(f"reference sweep: {sent} requests, {len(fields)} id fields, {in_body} in a body, {in_path} in a path, {accepted} answered 2xx")


CATALOG = json.loads((pathlib.Path(__file__).resolve().parents[1] / "fixtures/synthetic/demo_compliance.json").read_text())


def _records(t) -> dict:
    """One of each record the targeted cases name, made through the API by the tenant itself."""
    seed(t)
    with mode(t, "LOCAL_ENFORCE"):
        alert, sim = _evidence(t)
    assert t.post("/imports/compliance", CATALOG).status_code == 201
    incident = t.post("/incidents", {"title": "Synthetic: reference sweep", "severity": "low", "alert_ids": [alert]}).json()["id"]
    ev = t.post("/evidence", {"content_text": "synthetic evidence", "classification": "synthetic", "description": "synthetic evidence",
                              "valid_until": "2099-01-01T00:00:00Z"}).json()["id"]
    with t.conn() as c:
        asset = str(rows(c, "SELECT id FROM assets ORDER BY id LIMIT 1")[0]["id"])
        pair = rows(c, "SELECT obligation_id, control_id FROM obligation_controls ORDER BY 1, 2 LIMIT 1")[0]      # a control the obligation maps to
    return {"alert": alert, "simulation": sim, "incident": incident, "evidence": ev, "asset": asset,
            "control": str(pair["control_id"]), "obligation": str(pair["obligation_id"])}


def test_a_foreign_id_next_to_the_tenants_own_valid_records_is_still_not_found(tenant_a, tenant_b):
    """The sweep above fills a body with placeholders, so some routes refuse it before they look the id up. Here every other
    part of the request is tenant B's own valid record, and only the one id is tenant A's."""
    a, b = _records(tenant_a), _records(tenant_b)
    tables = _tables(tenant_a)
    before = _snapshot(tenant_a, tables)
    contain = lambda **over: {**_body(b["alert"], b["simulation"], key=f"ref-{uuid.uuid4()}"), **over}                    # noqa: E731
    text = {"content_text": "synthetic", "classification": "synthetic", "description": "synthetic", "valid_until": "2099-01-01T00:00:00Z"}
    review = {"applicability": "applicable", "rationale": "Synthetic rationale for the sweep."}
    cases = [
        ("/ai/containment", contain(alert_id=a["alert"]), "analyst"),
        ("/ai/containment", contain(simulation_id=a["simulation"]), "analyst"),
        ("/ai/containment", contain(incident_id=a["incident"]), "analyst"),
        ("/agent-runs", {"task_type": "alert_triage", "alert_id": a["alert"]}, "analyst"),
        ("/agent-runs", {"task_type": "incident_summary", "incident_id": a["incident"]}, "analyst"),
        # A triage of the tenant's own alert that also names an incident: the incident is looked up too (it was not until
        # 2026-12-30; a generated body found it). An id that exists nowhere gets the same answer.
        ("/agent-runs", {"task_type": "alert_triage", "alert_id": b["alert"], "incident_id": a["incident"]}, "analyst"),
        ("/agent-runs", {"task_type": "alert_triage", "alert_id": b["alert"], "incident_id": str(uuid.uuid4())}, "analyst"),
        ("/evidence", {**text, "incident_id": a["incident"]}, "analyst"),
        ("/exports", {"incident_id": a["incident"]}, "analyst"),
        (f"/controls/{b['control']}/assets", {"asset_ids": [a["asset"]]}, "analyst"),
        (f"/controls/{b['control']}/assets", {"asset_ids": [b["asset"], a["asset"]]}, "analyst"),
        (f"/controls/{b['control']}/evidence", {"evidence_id": a["evidence"], "result": "pass"}, "analyst"),
        (f"/controls/{a['control']}/evidence", {"evidence_id": b["evidence"], "result": "pass"}, "analyst"),
        (f"/obligations/{b['obligation']}/review", {**review, "reviewed_control_ids": [a["control"]]}, "approver"),
        (f"/obligations/{b['obligation']}/review", {**review, "reviewed_control_ids": [b["control"], a["control"]]}, "approver"),
        ("/incidents", {"title": "Synthetic: mixed", "severity": "low", "alert_ids": [b["alert"], a["alert"]]}, "analyst"),
    ]
    with mode(tenant_b, "LOCAL_ENFORCE"):
        for path, body, role in cases:
            r = tenant_b.post(path, body, role=role)
            assert r.status_code in (404, 409, 422), (path, body, r.status_code, r.text[:300])
            assert tenant_a.id not in r.text
        # The control: the same requests with tenant B's own ids are accepted, so the refusals above came from the one id.
        assert tenant_b.post("/ai/containment", contain()).status_code == 201
        assert tenant_b.post("/evidence", {**text, "incident_id": b["incident"]}).status_code == 201
        assert tenant_b.post(f"/controls/{b['control']}/assets", {"asset_ids": [b["asset"]]}).status_code in (200, 201)
        assert tenant_b.post(f"/controls/{b['control']}/evidence", {"evidence_id": b["evidence"], "result": "pass"}).status_code in (200, 201)
        assert tenant_b.post(f"/obligations/{b['obligation']}/review", {**review, "reviewed_control_ids": [b["control"]]}, role="approver").status_code == 200
    assert _snapshot(tenant_a, tables) == before
    assert _holds(tenant_b, tables, sorted(a.values())) == []


FIND_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
READ_ROLES = ("tenant_admin", "auditor", "approver", "analyst")
# Reads that take two ids and nothing else: asked in the second part, with tenant A's ids.
TWO_IDS = {"/ai/snapshots/compare": ("a", "b"), "/ai/frameworks/versions/compare": ("base", "other"), "/simulations/compare": ("a", "b"),
           "/graph/paths": ("from", "to")}
ONE_KEY = ("/graph/neighborhood", "/graph/impact", "/graph/relies-on")
NEEDS = {"/ai/memory/read": {"subject_ref": "x", "task_ref": "y"}}
# Answers "integrations are disabled" (409) before it reads anything, which is the default; not judged further here.
OFF = {"/ai/integrations/aegis-t2a/proposals/{plan_id}"}


def _read(t, path, **params):
    """The answer for the first role that may read the path, so that a 403 for one role does not pass for a clean answer."""
    last = None
    for role in READ_ROLES:
        last = t.client.get("/api/v1" + path, headers=t.h(role), params=params)
        if last.status_code != 403:
            return last
    return last


def test_no_read_of_the_application_shows_a_record_of_another_tenant(tenant_a, tenant_b):
    """Every GET the application declares, asked by tenant B: first as it is, then with tenant A's ids in its path and in
    its id parameters. No answer holds the id of a row of tenant A (other than the one id the request itself named)."""
    tenant_a.seed()
    a = _records(tenant_a)
    assert tenant_a.post("/simulations/outage", {"name": "synthetic run", "asset_failure_probability": 0.1, "trials": 50, "seed": 1}).status_code == 201
    tenant_b.seed()
    seed(tenant_b)
    tables = _tables(tenant_a)
    with tenant_a.conn() as c:
        with_id = [r["table_name"] for r in rows(c, """SELECT table_name FROM information_schema.columns WHERE column_name = 'id'
                                                       AND data_type = 'uuid' AND table_schema = 'public' AND table_name = ANY(:t)""", t=tables)]
        per_table = {table: [str(r["id"]) for r in rows(c, f"SELECT id FROM {table} ORDER BY id LIMIT 5000")] for table in with_id}  # noqa: S608
    ids = {i for got in per_table.values() for i in got}
    one_each = sorted(got[0] for got in per_table.values() if got)
    assert len(one_each) >= 35 and len(ids) >= 150, (len(one_each), len(ids))      # records of 35 kinds or more
    needles = (tenant_a.id, tenant_a.slug)

    def clean(r, where, sent=()):
        assert r.status_code < 500, (where, r.status_code, r.text[:200])
        for needle in needles:
            assert needle not in r.text, (where, needle)
        leaked = (set(FIND_ID.findall(r.text)) & ids) - set(sent)
        assert not leaked, (where, sorted(leaked)[:3])

    gets = sorted(p.removeprefix("/api/v1") for p, v in app.openapi()["paths"].items() if "get" in v)
    plain = [p for p in gets if "{" not in p and p not in TWO_IDS and p not in ONE_KEY]
    assert len(gets) >= 120 and len(plain) >= 85
    # 1. As it is. Tenant A's own answers are the control: its ids show in them, so the check can see a record.
    seen_by_owner = answered = 0
    for path in plain:
        r = _read(tenant_b, path, **NEEDS.get(path, {}))
        clean(r, path)
        answered += r.status_code == 200
        seen_by_owner += bool(set(FIND_ID.findall(_read(tenant_a, path, **NEEDS.get(path, {})).text)) & ids)
    assert answered >= len(plain) - 5 and seen_by_owner >= 25, (answered, seen_by_owner)
    # 2. Tenant A's ids in the path: not found, or (a read by name) an answer without a record of tenant A.
    asked = 0
    for path in (p for p in gets if "{" in p):
        for i in one_each:
            r = _read(tenant_b, "".join(i if part.startswith("{") else part for part in _parts(path)))
            asked += 1
            assert r.status_code in (200, 400, 403, 404, 422) or (r.status_code == 409 and path in OFF), (path, r.status_code, r.text[:200])
            clean(r, path, sent=(i,))
            if r.status_code == 200:                      # a name nobody of this tenant uses: an empty history, never the record
                assert "{external_id}" in path or "{node_key}" in path or "{ref}" in path, (path, r.text[:200])
    # 3. Tenant A's ids in the parameters that take an id, and as the key of a graph node.
    for path, (first, second) in TWO_IDS.items():
        for i in one_each:
            r = _read(tenant_b, path, **{first: i, second: i})
            asked += 1
            clean(r, path, sent=(i,))
            assert r.status_code != 200 or path == "/graph/paths", (path, r.text[:200])
    for path in ONE_KEY:
        for key in (a["asset"], f"asset:{a['asset']}", f"Asset:{a['asset']}", a["incident"]):
            r = _read(tenant_b, path, node_key=key)
            asked += 1
            clean(r, path, sent=(a["asset"], a["incident"]))
    for path in ("/alerts", "/events", "/findings", "/evidence", "/plans", "/audit"):     # list filters that take an id
        for name in ("asset_id", "incident_id", "alert_id", "object_id", "actor_id"):
            r = _read(tenant_b, path, **{name: a["asset"] if name == "asset_id" else a["incident"]})
            asked += 1
            clean(r, path, sent=(a["asset"], a["incident"]))
    assert asked > 800, asked
