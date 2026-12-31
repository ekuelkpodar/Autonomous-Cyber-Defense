"""Patch review queue (037): open findings grouped by software, and a drafted internal review that is an ordinary plan."""
from packages.core.db import scalar
from packages.risk import patching
from tests.test_exposure import _audit_entries, _tenant


def test_the_queue_groups_open_findings_by_software_in_a_stated_order(tenant_a, tenant_b):
    _tenant(tenant_a)
    before = _audit_entries(tenant_a)
    r = tenant_a.get("/patch-reviews", role="viewer")
    assert r.status_code == 200, r.text
    doc = r.json()
    items = doc["items"]
    # web_ is on three assets (one internet-exposed) with a known-exploited vulnerability, auth_ on one, lib_ on one without.
    # The component whose version could not be compared is a candidate and is not in the queue.
    shape = [(i["software"].split()[1].split("_")[0], i["assets"]["total"], i["assets"]["internet_exposed"], i["vulnerabilities"]["kev_listed"],
              i["open_findings"]) for i in items]
    assert shape == [("web", 3, 1, 1, 3), ("auth", 1, 0, 1, 1), ("lib", 1, 0, 0, 1)], shape
    web = items[0]
    assert web["assets"]["listed"][0]["external_id"] == "a-web"                    # the internet-exposed asset is named first
    assert web["services_on_these_assets"]["listed"] == ["Cache", "Front"] and web["reviews_already_open"] == []
    assert web["earliest_kev_due_date_in_catalog"] is None and web["vulnerabilities"]["listed"][0]["kev_listed"] is True
    assert doc["complete"] is True and "not a schedule" in doc["order"] and "patches nothing" in doc["caution"]
    assert _audit_entries(tenant_a) == before                                        # a read stores nothing
    assert tenant_b.get("/patch-reviews").json()["items"] == []


def test_a_draft_is_an_ordinary_plan_that_a_second_person_reviews_and_nothing_is_patched(tenant_a, tenant_b):
    _tenant(tenant_a)
    web = tenant_a.get("/patch-reviews").json()["items"][0]
    assert tenant_a.post("/patch-reviews/drafts", {"key": web["key"]}, role="viewer").status_code == 403
    assert tenant_a.post("/patch-reviews/drafts", {"key": "0" * 64}).status_code == 404
    assert tenant_b.post("/patch-reviews/drafts", {"key": web["key"]}).status_code == 404          # another tenant's queue does not hold it
    r = tenant_a.post("/patch-reviews/drafts", {"key": web["key"]})
    assert r.status_code == 201, r.text
    plan = r.json()["plan"]
    assert plan["action_type"] == "open_patch_review" and plan["state"] == "VALIDATED" and plan["provenance"]["mode"] == "simulation-only"
    assert sorted(plan["target_asset_ids"]) == sorted(a["id"] for a in web["assets"]["listed"]) and r.json()["assets_not_named_in_this_plan"] == 0
    assert "version match" in plan["rationale"] and web["vulnerabilities"]["listed"][0]["id"] in plan["rationale"]
    # The same item again is the same plan, not a second one.
    again = tenant_a.post("/patch-reviews/drafts", {"key": web["key"]})
    assert again.status_code == 200 and again.json()["plan"]["id"] == plan["id"] and again.json()["created"] is False
    # The queue shows the open review instead of offering another draft.
    now = tenant_a.get("/patch-reviews").json()["items"][0]
    assert now["reviews_already_open"] == [{"plan_id": plan["id"], "state": "VALIDATED"}]
    # From here it is the plan workflow: simulated (the precondition finds the open findings), then reviewed by someone else.
    sim = tenant_a.post(f"/plans/{plan['id']}/simulate")
    assert sim.status_code == 200, sim.text
    summary = sim.json()["simulation_summary"]
    assert summary["executed"] is False and summary["external_changes"] == "none" and summary["all_preconditions_passed"] is True
    full = tenant_a.get(f"/plans/{plan['id']}").json()
    assert full["state"] == "REVIEW_REQUIRED"
    own = tenant_a.post(f"/plans/{plan['id']}/review", {"decision": "approve", "digest": full["approval_digest"]})
    assert own.status_code in (403, 409), own.text                                   # the author cannot approve their own draft
    # Nothing about the findings or components changed: the software is as exposed as before.
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM vulnerability_findings WHERE status = 'open'") == 5


def test_more_assets_than_a_plan_can_name_are_said_and_a_capped_read_builds_no_queue(tenant_a, monkeypatch):
    _tenant(tenant_a)
    monkeypatch.setattr(patching, "PLAN_ASSETS", 2)
    web = tenant_a.get("/patch-reviews").json()["items"][0]
    assert web["assets"]["total"] == 3 and [a["external_id"] for a in web["assets"]["listed"]] == ["a-web", "a-cache"]
    r = tenant_a.post("/patch-reviews/drafts", {"key": web["key"]})
    assert r.status_code == 201 and r.json()["assets_not_named_in_this_plan"] == 1 and "1 further asset(s) are not named" in r.json()["plan"]["rationale"]
    monkeypatch.setattr(patching, "FINDING_CAP", 2)
    doc = tenant_a.get("/patch-reviews").json()
    assert doc["complete"] is None and doc["items"] == [] and "no queue was built" in doc["reason"]
    assert tenant_a.post("/patch-reviews/drafts", {"key": web["key"]}).status_code == 404
