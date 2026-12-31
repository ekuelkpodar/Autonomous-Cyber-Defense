"""Every route checks a permission first, and a role that lacks it changes nothing.

The routes are read from the application and from the route modules, so a new route is covered the day it is added.
"""
import ast
import pathlib
import uuid

import pytest

from apps.api.main import app
from packages.core.db import rows
from packages.policy.engine import PERMISSIONS, authorize
from tests.conftest import ROLES
from tests.test_ai_governance import seed
from tests.test_ai_isolation_sweep import _fingerprint

pytestmark = pytest.mark.security

ROUTES = pathlib.Path(__file__).resolve().parents[1] / "apps" / "api" / "routes"
ALLOWED_BODY_STOPS = 0          # requests that may stop at the body check instead of reaching the permission check
VERBS = ("get", "post", "put", "patch", "delete")
# Routes that do not start with a permission check, each with the reason. Anything else fails the first test.
NO_PERMISSION_FIRST = {
    ("post", "/auth/dev-login"): "issues the token; refused outside development",
    ("get", "/auth/me"): "the caller's own user record",
    ("post", "/auth/revoke-tokens"): "the caller's own tokens",
    ("get", "/health/live"): "no tenant data",
    ("get", "/health/ready"): "no tenant data",
    ("post", "/ai/events/signed-batches"): "a machine credential: the signature is the check (tests/test_ai_machine.py)",
    ("post", "/ai/decisions/signed"): "a machine credential: the signature is the check (tests/test_ai_machine.py)",
    ("post", "/ai/coverage/mappings/withdraw"): "either of two permissions; its first statement tests one and requires the other",
}


def _handlers():
    """(verb, path, permission named by the first statement or None) for every route handler in the route modules."""
    for p in sorted(ROUTES.glob("*.py")):
        for fn in ast.parse(p.read_text()).body:
            if not isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            for d in fn.decorator_list:
                if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in VERBS:
                    body = [s for s in fn.body if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))]
                    first = body[0]
                    perm = None
                    if (isinstance(first, ast.Expr) and isinstance(first.value, ast.Call) and ast.unparse(first.value.func) == "ctx.require"
                            and isinstance(first.value.args[0], ast.Constant)):
                        perm = first.value.args[0].value
                    yield d.func.attr, d.args[0].value, perm


def test_every_route_handler_starts_with_a_permission_check():
    found = list(_handlers())
    declared = {(verb, path.removeprefix("/api/v1")) for path, v in app.openapi()["paths"].items() for verb in v if verb in VERBS}
    assert {(verb, path) for verb, path, _ in found} == declared            # the modules and the application name the same routes
    without = {(verb, path) for verb, path, perm in found if perm is None}
    assert without == set(NO_PERMISSION_FIRST)
    assert all(perm in PERMISSIONS for _, _, perm in found if perm)          # an unknown permission would deny everyone


def test_a_role_without_the_permission_gets_a_refusal_and_changes_nothing(tenant_a):
    seed(tenant_a)
    before = _fingerprint(tenant_a)
    had = _rows(tenant_a)
    asked = refused_by_permission = 0
    spec = app.openapi()
    for verb, path, perm in _handlers():
        if perm is None or verb == "get":
            continue
        url = "/api/v1" + "".join(str(uuid.uuid4()) if part.startswith("{") else part for part in _parts(path))
        for role in ROLES:
            if authorize(role, perm).allow:
                continue
            required = {q["name"]: "x" for q in spec["paths"]["/api/v1" + path][verb].get("parameters", []) if q["in"] == "query" and q.get("required")}
            r = tenant_a.client.request(verb.upper(), url, headers=tenant_a.h(role), json=_minimal_body(spec, verb, path), params=required)
            assert r.status_code in (403, 422), (verb, path, role, r.status_code, r.text[:200])
            asked += 1
            refused_by_permission += r.status_code == 403
    # Every request reached the permission check: none stopped at the body check before it. A new route whose body the
    # builder below cannot fill fails here, until the builder learns its pattern.
    assert asked > 200 and refused_by_permission >= asked - ALLOWED_BODY_STOPS, (asked, refused_by_permission)
    assert _fingerprint(tenant_a) == before
    now = _rows(tenant_a)
    assert {t: n for t, n in now.items() if t != "audit_log"} == {t: n for t, n in had.items() if t != "audit_log"}
    # Each refusal by the permission check is in the audit log, as a denial.
    with tenant_a.conn() as c:
        denied = rows(c, "SELECT count(*) AS n FROM audit_log WHERE action LIKE 'authz.%' AND decision = 'deny'")[0]["n"]
    assert denied >= now["audit_log"] - had["audit_log"] > 0


def _rows(t) -> dict:
    """Row count of every table that holds tenant rows."""
    with t.conn() as c:
        tables = [r["table_name"] for r in rows(c, """SELECT c.table_name FROM information_schema.columns c
                                                      JOIN information_schema.tables t USING (table_schema, table_name)
                                                      WHERE c.column_name = 'tenant_id' AND c.table_schema = 'public'
                                                        AND t.table_type = 'BASE TABLE' ORDER BY 1""")]
        return {table: rows(c, f"SELECT count(*) AS n FROM {table}")[0]["n"] for table in tables}  # noqa: S608


def _parts(path: str) -> list[str]:
    out, rest = [], path
    while "{" in rest:
        head, _, tail = rest.partition("{")
        name, _, rest = tail.partition("}")
        out += [head, "{" + name + "}"]
    return out + [rest]


def _minimal_body(spec: dict, verb: str, path: str):
    """A body with the required fields of the route's schema, as far as the schema says how to fill them."""
    try:
        schema = spec["paths"]["/api/v1" + path][verb]["requestBody"]["content"]["application/json"]["schema"]
    except KeyError:
        return {}
    return _fill(spec, schema, 0)


def _fill(spec: dict, s: dict, depth: int):
    if "$ref" in s:
        return _fill(spec, spec["components"]["schemas"][s["$ref"].rsplit("/", 1)[1]], depth + 1)
    if "const" in s:
        return s["const"]
    if "enum" in s:
        return s["enum"][0]
    for key in ("anyOf", "oneOf", "allOf"):
        if key in s:
            return _fill(spec, next((x for x in s[key] if x.get("type") != "null"), s[key][0]), depth + 1)
    kind = s.get("type")
    if kind == "object":
        return {k: _fill(spec, v, depth + 1) for k, v in s.get("properties", {}).items() if k in s.get("required", []) and depth < 8}
    if kind == "array":
        return [_fill(spec, s.get("items", {}), depth + 1) for _ in range(s.get("minItems", 0))]
    if kind == "integer":
        return max(1, int(s.get("minimum", s.get("exclusiveMinimum", 0)) + 1)) if "maximum" not in s else int(s.get("minimum", s["maximum"]))
    if kind == "number":
        return float(s.get("minimum", 0.5))
    if kind == "boolean":
        return False
    if kind == "string":
        if s.get("format") == "uuid":
            return str(uuid.uuid4())
        if s.get("format") == "date":
            return "2026-01-01"
        if s.get("format") == "date-time":
            return "2026-01-01T00:00:00Z"
        pattern = s.get("pattern", "")
        if pattern.startswith("^[0-9a-fA-F]{8}-"):
            return str(uuid.uuid4())
        if pattern.startswith("^AIS-"):
            return "AIS-01"
        if pattern.startswith("^D3-"):
            return "D3-X"
        if "[0-9a-f" in pattern:
            return "a" * max(64, s.get("minLength", 64))
        return "x" * max(3, s.get("minLength", 3))
    return {}


# Routes that answer without a token: nothing of a tenant is behind them.
OPEN = {("post", "/auth/dev-login"), ("get", "/health/live"), ("get", "/health/ready")}


def test_no_route_answers_without_a_valid_token(tenant_a):
    seed(tenant_a)
    had = _rows(tenant_a)
    spec, asked = app.openapi(), 0
    token = tenant_a.h("tenant_admin")["Authorization"]
    forged = token[:-6] + ("aaaaaa" if not token.endswith("aaaaaa") else "bbbbbb")          # a real token with another signature
    for verb, path, _ in _handlers():
        if (verb, path) in OPEN:
            continue
        url = "/api/v1" + "".join(str(uuid.uuid4()) if part.startswith("{") else part for part in _parts(path))
        body = None if verb == "get" else _minimal_body(spec, verb, path)
        for headers in ({}, {"Authorization": "Bearer not-a-token"}, {"Authorization": forged}, {"Authorization": token.removeprefix("Bearer ")}):
            r = tenant_a.client.request(verb.upper(), url, headers=headers, json=body)
            assert r.status_code == 401, (verb, path, headers, r.status_code, r.text[:200])
            assert tenant_a.slug not in r.text and tenant_a.id not in r.text
            asked += 1
    assert asked > 800
    assert _rows(tenant_a) == had                                            # not even an audit entry: nobody was identified


def test_every_answer_carries_the_browser_headers(tenant_a):
    from apps.api import main
    answers = {"api": tenant_a.get("/assets"), "refused": tenant_a.client.get("/api/v1/assets"), "missing": tenant_a.get("/no-such-route"),
               "console": tenant_a.client.get("/"), "docs": tenant_a.client.get(main.DOCS_PATH)}
    for name, r in answers.items():
        assert (r.headers["X-Content-Type-Options"], r.headers["X-Frame-Options"], r.headers["Referrer-Policy"]) == ("nosniff", "DENY", "no-referrer")
        policy = r.headers.get("Content-Security-Policy")
        if name == "docs":
            assert policy is None                      # stated exception: that page loads its script from a CDN
        elif name == "console":
            assert policy == main.CSP_CONSOLE
        else:
            assert policy == main.CSP_API == "default-src 'none'; frame-ancestors 'none'"
    # The console may run only its own scripts: no inline script, no evaluation, no other origin.
    script = next(p for p in main.CSP_CONSOLE.split("; ") if p.startswith("script-src"))
    assert script == "script-src 'self'" and "unsafe-eval" not in main.CSP_CONSOLE and "*" not in main.CSP_CONSOLE
