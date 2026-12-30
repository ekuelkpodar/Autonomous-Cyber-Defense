"""No read answers a hostile parameter value with a server error.

Every query parameter of every GET route the application declares is given values a caller could send: wrong types,
extremes, text PostgreSQL cannot hold, quoting, long strings. The answer must be the read or a refusal, never a 500.
"""
import uuid

import pytest

from apps.api.main import app
from tests.test_ai_governance import seed

pytestmark = pytest.mark.security

VALUES = ("", "0", "-1", "1", "999999999999999999999", "1e9", "abc", "true", "null", "' OR 1=1 --", '";--', "%", "_", "\\", "a" * 5000,
          "\x00", "x\x00y", "\ud7ff", "é", "../../etc", "2026-13-45", "2026-01-01T00:00:00Z", "00000000-0000-0000-0000-000000000000",
          "{}", "[1]", "a,b", " ", "*")


def _gets():
    for path, v in sorted(app.openapi()["paths"].items()):
        if "get" in v:
            yield path, [p["name"] for p in v["get"].get("parameters", []) if p["in"] == "query"], \
                {p["name"] for p in v["get"].get("parameters", []) if p["in"] == "query" and p.get("required")}


def test_no_read_answers_a_hostile_parameter_with_a_server_error(tenant_a):
    tenant_a.seed()
    seed(tenant_a)
    asked, bad = 0, []
    h = tenant_a.h("tenant_admin")
    for path, names, required in _gets():
        url = "".join(str(uuid.uuid4()) if i % 2 else part for i, part in enumerate(path.replace("}", "{").split("{")))
        for name in names:
            for value in VALUES:
                # The other required parameters get a plain value, so that the one under test is what is judged.
                params = {**{n: "x" for n in required if n != name}, name: value}
                r = tenant_a.client.get(url, headers=h, params=params)
                asked += 1
                if r.status_code >= 500:
                    bad.append((path, name, value[:30], r.status_code))
    assert asked > 3000
    assert bad == [], bad[:40]


IDS = ("abc", "0", "-1", "'", "%27", "%00", "a" * 300, "00000000-0000-0000-0000-000000000000", "..", "%2e%2e", "é", "1;2", "x y", "*",
       "00000000-0000-0000-0000-00000000000g", "{id}")


def test_no_route_answers_a_hostile_path_value_with_a_server_error(tenant_a):
    seed(tenant_a)
    asked, bad = 0, []
    h = tenant_a.h("tenant_admin")
    for path, v in sorted(app.openapi()["paths"].items()):
        if "{" not in path:
            continue
        for verb in v:
            for value in IDS:
                url = "".join(value if i % 2 else part for i, part in enumerate(path.replace("}", "{").split("{")))
                r = tenant_a.client.request(verb.upper(), url, headers=h, json=None if verb == "get" else {})
                asked += 1
                if r.status_code >= 500 or r.status_code // 100 == 2:
                    bad.append((verb, path, value[:30], r.status_code))
    assert asked > 500
    assert bad == [], bad[:40]


HOSTILE = (None, "", "x\x00y", "a" * 20000, "é\u202e", -1, 0, 2 ** 63, 1e308, True, [], {}, [None], {"a": {"b": "\x00"}}, "' OR 1=1 --",
           "00000000-0000-0000-0000-000000000000", "9999-12-31T23:59:59Z", [["x"]])


def _variants(body):
    """The body with one field replaced by each hostile value: top-level fields, and the fields of nested objects and list items."""
    if not isinstance(body, dict):
        return
    for key, held in body.items():
        for value in HOSTILE:
            yield {**body, key: value}
        inner = held[0] if isinstance(held, list) and held and isinstance(held[0], dict) else held
        if isinstance(inner, dict):
            for k in inner:
                for value in HOSTILE:
                    changed = {**inner, k: value}
                    yield {**body, key: [changed] if isinstance(held, list) else changed}


def test_no_write_answers_a_hostile_body_with_a_server_error(tenant_a):
    from tests.test_permission_sweep import VERBS, _minimal_body
    seed(tenant_a)
    spec, asked, bad, stored, unauthenticated = app.openapi(), 0, [], 0, set()
    for path, v in sorted(spec["paths"].items()):
        for verb in v:
            short = path.removeprefix("/api/v1")
            # Revoking the caller's tokens would leave every later request of this sweep unauthenticated, and so untested.
            if verb == "get" or verb not in VERBS or short == "/auth/revoke-tokens":
                continue
            url = "".join(str(uuid.uuid4()) if i % 2 else part for i, part in enumerate(path.replace("}", "{").split("{")))
            base = _minimal_body(spec, verb, short)
            for role in ("tenant_admin", "analyst", "approver"):
                for body in [base, [], "x", None, *_variants(base)]:
                    r = tenant_a.client.request(verb.upper(), url, headers=tenant_a.h(role), json=body)
                    asked += 1
                    stored += r.status_code // 100 == 2
                    if r.status_code == 401:
                        unauthenticated.add(short)
                    if r.status_code >= 500:
                        bad.append((verb, short, role, str(body)[:120], r.status_code))
    assert asked > 3000
    assert bad == [], bad[:40]
    # The sweep stayed signed in: only the two machine routes (a signature instead) and the login itself (no such user)
    # answered "unauthenticated". And part of it reached the handlers.
    assert unauthenticated == {"/ai/events/signed-batches", "/ai/decisions/signed", "/auth/dev-login"} and stored > 100
