"""A tenant's own mappings from an AI risk category to a framework record: stated by one person, reviewed by another,
kept with the versions they were stated for, and read by nothing that decides or detects."""
import pathlib

import pytest
from sqlalchemy.exc import ProgrammingError

from packages.aigov import domains, mappings
from packages.core.db import scalar

M = {"category_id": "AIS-01", "framework": "owasp-llm-2025", "item": "LLM01:2025", "reason": "Our security lead reads them as the same concern."}


def test_a_mapping_is_proposed_by_one_person_and_stands_only_after_another_accepts_it(tenant_a, tenant_b):
    assert tenant_a.get("/ai/coverage/mappings").json()["items"] == []                       # the platform ships none
    assert tenant_a.post("/ai/coverage/mappings", M, role="auditor").status_code == 403
    for bad in ({**M, "item": "LLM99:2025"}, {**M, "framework": "no-such-framework"}, {**M, "category_id": "AIS-99"},
                {**M, "framework": "mitre-attack", "item": "T1059"}):                                # not listed here: nothing is invented
        assert tenant_a.post("/ai/coverage/mappings", bad).status_code == 404, bad
    assert tenant_a.post("/ai/coverage/mappings", {**M, "reason": "short"}).status_code == 422
    m = tenant_a.post("/ai/coverage/mappings", M, role="tenant_admin")
    assert m.status_code == 201, m.text
    m = m.json()
    assert (m["status"], m["item_title"], m["category"], m["flags"], m["in_version_in_use"]) == ("proposed", "Prompt Injection", "Direct prompt injection", [], True)
    assert m["stated_for"]["registry"] == domains.REGISTRY_VERSION and m["stated_for"]["framework_version"] == "2025"
    assert tenant_a.post("/ai/coverage/mappings", M).json()["error"]["code"] == "already_stated"
    review = {**M, "decision": "accepted", "reason": "Agreed after reading both entries."}
    assert tenant_a.post("/ai/coverage/mappings/review", review, role="tenant_admin").json()["error"]["code"] == "same_person"
    assert tenant_a.post("/ai/coverage/mappings/review", review, role="analyst").status_code == 403
    done = tenant_a.post("/ai/coverage/mappings/review", review, role="approver").json()
    assert done["status"] == "accepted" and done["entries"] == 2 and done["by"].startswith("approver@")
    assert tenant_a.post("/ai/coverage/mappings/review", review, role="approver").json()["error"]["code"] == "not_waiting"
    listed = tenant_a.get("/ai/coverage/mappings").json()
    assert listed["counts"] == {"proposed": 0, "accepted": 1, "rejected": 0, "withdrawn": 0} and listed["complete"] is True
    assert "not evidence" in listed["note"] and {f["id"] for f in listed["frameworks"]} >= {"owasp-llm-2025", "mitre-atlas"}
    assert tenant_b.get("/ai/coverage/mappings").json()["items"] == []                                # the other tenant sees none of it
    assert tenant_b.post("/ai/coverage/mappings/review", review, role="approver").status_code == 404
    # Withdrawing keeps the history; it can then be stated again, and a rejection is a state of its own.
    gone = tenant_a.post("/ai/coverage/mappings/withdraw", {**M, "reason": "The category list changed for us."}, role="approver").json()
    assert gone["status"] == "withdrawn" and gone["entries"] == 3
    assert tenant_a.post("/ai/coverage/mappings/withdraw", {**M, "reason": "The category list changed for us."}).json()["error"]["code"] == "not_standing"
    again = tenant_a.post("/ai/coverage/mappings", M, role="analyst").json()
    assert again["status"] == "proposed" and again["entries"] == 4
    no = tenant_a.post("/ai/coverage/mappings/review", {**review, "decision": "rejected"}, role="approver").json()
    assert no["status"] == "rejected"
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM ai_category_mappings") == 5
        assert scalar(c, "SELECT count(*) FROM audit_log WHERE action LIKE 'ai.category_mapping.%'") == 5
        for sql in ("UPDATE ai_category_mappings SET event = 'accepted'", "DELETE FROM ai_category_mappings"):      # append-only
            with pytest.raises(ProgrammingError), c.begin_nested():
                c.exec_driver_sql(sql)


def test_a_mapping_whose_record_the_list_in_use_lacks_is_flagged_and_cannot_be_accepted(tenant_a):
    atlas = {"framework": "mitre-atlas", "item": "AML.T0051", "category_id": "AIS-01", "reason": "Stated against the bundled list."}
    assert tenant_a.post("/ai/coverage/mappings", atlas, role="tenant_admin").status_code == 201
    smaller = {"version": {"id": "x", "version": "9.9.9-test", "source_sha256": "0" * 64, "imported_at": None, "activated_at": None,
                           "activated_by": None, "publisher_note": None},
               "records": [{"id": "AML.TA0001", "name": "Only tactic", "kind": "tactic", "parent": None, "related": []}]}
    with tenant_a.conn() as c:
        seen = mappings.listing(c, smaller)["items"][0]
        assert seen["flags"] == ["not_in_version_in_use", "stated_for_another_framework_version"] and seen["status"] == "proposed"   # kept, not dropped
        with pytest.raises(mappings.MappingError) as e:
            mappings.review(c, tenant_a.id, tenant_a.users["approver"], "AIS-01", "mitre-atlas", "AML.T0051", "accepted", "Looks right to me.", smaller)
        assert e.value.code == "not_in_version_in_use"
        out = mappings.review(c, tenant_a.id, tenant_a.users["approver"], "AIS-01", "mitre-atlas", "AML.T0051", "rejected", "No longer listed.", smaller)
        assert out["status"] == "rejected" and out["item_title"]                                    # the title it was stated with is kept


def test_nothing_that_decides_or_detects_reads_the_mappings():
    root = pathlib.Path(__file__).resolve().parents[1] / "packages"
    readers = sorted(str(p.relative_to(root)) for p in root.rglob("*.py") if "ai_category_mappings" in p.read_text())
    assert readers == ["aigov/mappings.py", "core/provision.py"]
    src = (root / "aigov" / "mappings.py").read_text()
    assert "decide" not in src.split('"""', 2)[2] and "from packages.aigov import domains, frameworks\n" in src     # and it reads no decision
