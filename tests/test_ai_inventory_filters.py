"""Inventory filters are applied by the server to every record, so a match beyond the first page is reached."""
from packages.aigov import demo
from packages.core.db import execute, scalar


def _all(tenant, path, **params):
    items, cursor, pages = [], None, 0
    while True:
        page = tenant.get(path, params={**params, "limit": 2, **({"cursor": cursor} if cursor else {})}, role="viewer").json()
        items += page["items"]
        cursor, pages = page["next_cursor"], pages + 1
        if not cursor:
            return items, pages


def test_agent_and_tool_filters_reach_records_beyond_the_first_page(tenant_a, tenant_b):
    tenant_a.seed()
    tenant_b.seed()
    with tenant_a.conn() as c:
        demo.seed_freight(c, tenant_a.id, tenant_a.users["analyst"], "OBSERVE")
        asset = scalar(c, "SELECT asset_id FROM ai_agents LIMIT 1")
        for i in range(5):
            execute(c, """INSERT INTO ai_agents (tenant_id, external_id, name, asset_id, status, approval_state, data_label)
                          VALUES (:t, :e, :n, :a, :s, 'revoked', 'synthetic')""",
                    t=tenant_a.id, e=f"test-filter-agent-{i}", n=f"Filter test agent {i} (synthetic)", a=asset, s="retired" if i % 2 == 0 else "suspended")
            execute(c, """INSERT INTO ai_tools (tenant_id, external_id, tool_version, name, manifest_sha256, status, data_label)
                          VALUES (:t, :e, '1.0.0', :n, :m, 'suspended', 'synthetic')""",
                    t=tenant_a.id, e=f"test-filter-tool-{i}", n=f"Filter test tool {i} (synthetic)", m="0" * 64)
        totals = (scalar(c, "SELECT count(*) FROM ai_agents"), scalar(c, "SELECT count(*) FROM ai_tools"))
    retired, pages = _all(tenant_a, "/ai/assets", status="retired")
    assert sorted(x["external_id"] for x in retired) == [f"test-filter-agent-{i}" for i in (0, 2, 4)] and pages == 2
    both, _ = _all(tenant_a, "/ai/assets", status="suspended", approval_state="revoked")
    assert sorted(x["external_id"] for x in both) == ["test-filter-agent-1", "test-filter-agent-3"]
    assert _all(tenant_a, "/ai/assets", status="suspended", approval_state="approved")[0] == []
    assert len(_all(tenant_a, "/ai/assets")[0]) == totals[0]
    suspended, pages = _all(tenant_a, "/ai/tools", status="suspended")
    assert sorted(x["external_id"] for x in suspended) == [f"test-filter-tool-{i}" for i in range(5)] and pages == 3
    assert len(_all(tenant_a, "/ai/tools")[0]) == totals[1]
    # A value that is not a status matches nothing; it is not ignored.
    assert _all(tenant_a, "/ai/tools", status="nonsense")[0] == []
    assert tenant_b.get("/ai/assets", params={"status": "retired"}).json()["items"] == []
