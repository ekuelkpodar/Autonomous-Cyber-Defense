"""Export of AI records and its history (owner decision of 2026-12-29)."""
import io
import json
import os
import zipfile

from apps.api.settings import DEV_EXPORT_KEY
from packages.aigov import demo
from packages.aigov import export as ai_export
from packages.core.cases import verify_bundle
from packages.core.db import rows, scalar


def _seed(t):
    with t.conn() as c:
        demo.seed_freight(c, t.id, t.users["analyst"], "SHADOW")


def test_an_ai_export_verifies_says_what_it_holds_and_is_listed_in_the_history(tenant_a, tenant_b):
    _seed(tenant_a)
    _seed(tenant_b)
    assert tenant_a.get("/ai/exports", role="auditor").json()["items"] == []
    exp = tenant_a.post("/ai/exports", {"days": 7}, role="auditor")
    assert exp.status_code == 201, exp.text
    out = exp.json()
    assert out["manifest"]["kind"] == "ai" and out["scope"]["complete"] is True and out["scope"]["window"]["days"] == 7
    dl = tenant_a.get(f"/exports/{out['id']}/download", role="auditor")
    res = verify_bundle(dl.content, DEV_EXPORT_KEY)
    assert res["ok"] is True and res["signature_checked"] and res["tenant_id"] == tenant_a.id
    z = zipfile.ZipFile(io.BytesIO(dl.content))
    scope = json.loads(z.read("scope.json"))
    with tenant_a.conn() as c:
        for name, table, _cols, _time, _order in ai_export._FILES:
            got = json.loads(z.read(name))
            assert len(got) == scope["files"][name]["rows"] == scalar(c, f"SELECT count(*) FROM {table}"), name    # seeded just now: all in the window
            assert scope["files"][name]["complete"] is True
            assert all("tenant_id" not in r for r in got)
    agents = json.loads(z.read("agents.json"))
    assert agents and all("purpose" not in a for a in agents) and all("purpose" not in d for d in json.loads(z.read("delegations.json")))
    assert json.loads(z.read("decisions.json")) and json.loads(z.read("events.json"))
    everything = b"".join(z.read(n) for n in z.namelist()).decode()
    assert tenant_b.id not in everything and tenant_b.slug not in everything
    assert "an allow answer is not an action" in json.loads(z.read("manifest.json"))["note"]
    assert any("audit entries" in n for n in scope["not_included"])

    hist = tenant_a.get("/ai/exports", role="auditor").json()
    assert hist["total"] == 1 and "retention" in hist["note"]
    h = hist["items"][0]
    assert (h["id"], h["actor_email"], h["complete"], h["file_held"]) == (out["id"], f"auditor@{tenant_a.slug}.example", True, True)
    assert h["window"]["days"] == 7 and h["rows"]["agents.json"] == len(agents) and h["files"] == len(ai_export._FILES) + 1
    assert tenant_b.get("/ai/exports", role="auditor").json()["items"] == []            # another tenant's history is its own
    assert tenant_b.get(f"/exports/{out['id']}/download", role="auditor").status_code == 404
    with tenant_a.conn() as c:
        assert [r["object_id"] for r in rows(c, "SELECT object_id FROM audit_log WHERE action = 'export.create'")] == [out["id"]]


def test_an_ai_export_needs_the_export_permission_and_a_usable_window(tenant_a):
    assert tenant_a.post("/ai/exports", {"days": 7}, role="viewer").status_code == 403
    assert tenant_a.get("/ai/exports", role="viewer").status_code == 403
    for bad in ({"days": 0}, {"days": 367}, {"days": "7"}, {"days": 7, "tables": ["users"]}):
        assert tenant_a.post("/ai/exports", bad, role="auditor").status_code == 422, bad
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM exports") == 0


def test_a_file_that_was_cut_says_so_and_a_window_leaves_older_records_out(tenant_a, monkeypatch):
    _seed(tenant_a)
    with tenant_a.conn() as c:
        n_events = scalar(c, "SELECT count(*) FROM ai_events")
    assert n_events > 2
    monkeypatch.setattr(ai_export, "ROW_CAP", 2)
    out = tenant_a.post("/ai/exports", {"days": 30}, role="auditor").json()
    f = out["scope"]["files"]["events.json"]
    assert (f["rows"], f["complete"]) == (2, False) and "older rows" in f["note"] and out["scope"]["complete"] is False
    h = tenant_a.get("/ai/exports", role="auditor").json()["items"][0]
    assert h["complete"] is False                                                      # the history never shows a cut export as whole
    monkeypatch.setattr(ai_export, "ROW_CAP", 10_000)
    admin = tenant_a.admin
    with admin.begin() as c:                                                           # age the events: outside a one-day window
        c.exec_driver_sql("ALTER TABLE ai_events DISABLE TRIGGER USER")
        c.exec_driver_sql(f"SELECT set_config('app.tenant_id', '{tenant_a.id}', true)")      # the owner is under row security too
        c.exec_driver_sql(f"UPDATE ai_events SET ingested_at = ingested_at - interval '3 days' WHERE tenant_id = '{tenant_a.id}'")
        c.exec_driver_sql("ALTER TABLE ai_events ENABLE TRIGGER USER")
    one_day = tenant_a.post("/ai/exports", {"days": 1}, role="auditor").json()["scope"]["files"]
    assert one_day["events.json"] == {"rows": 0, "complete": True, "selected_by": "ingested_at in the window"}
    assert one_day["agents.json"]["rows"] > 0 and one_day["agents.json"]["selected_by"] == "all stored rows"
    assert tenant_a.post("/ai/exports", {"days": 30}, role="auditor").json()["scope"]["files"]["events.json"]["rows"] == n_events


def test_the_history_says_when_a_file_is_no_longer_held(tenant_a):
    _seed(tenant_a)
    out = tenant_a.post("/ai/exports", {}, role="auditor").json()
    with tenant_a.conn() as c:
        path = scalar(c, "SELECT path FROM exports WHERE id = CAST(:i AS uuid)", i=out["id"])
    os.remove(path)
    assert tenant_a.get("/ai/exports", role="auditor").json()["items"][0]["file_held"] is False
