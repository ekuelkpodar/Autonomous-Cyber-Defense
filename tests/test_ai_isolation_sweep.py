"""Every AI read, asked by another tenant, shows nothing of the tenant that holds the records.

The list of reads is taken from the application's own routes, so a new AI read is covered the day it is added, or
this test fails until it is named here with the parameters it needs.
"""
import re

import pytest

from apps.api.main import app
from packages.core.db import rows
from tests.test_ai_governance import seed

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
