"""Framework reference records: identifiers only, proposed links only, no claim of conformance."""
import pytest

from packages.aigov import frameworks, rules
from packages.core.db import scalar


def test_links_are_proposed_point_at_recorded_identifiers_and_claim_nothing(tenant_a):
    cat = tenant_a.get("/ai/frameworks").json()
    by_id = {f["id"]: f for f in cat["frameworks"]}
    assert cat["verified_links"] == 0 and cat["links"]
    for link in cat["links"]:
        assert link["status"] == "proposed" and link["reviewer"] is None and link["evidence_status"] == "none"
        assert link["item"] in {i["id"] for i in by_id[link["framework"]]["items"]} and link["rationale"]
    # A framework whose identifiers were not read lists none, and nothing is linked to it.
    for f in cat["frameworks"]:
        assert f["source_url"].startswith("https://") and f["gaps"]
        if f["identifiers"] != "read_from_publisher_page":
            assert f["items"] == [] and not [x for x in cat["links"] if x["framework"] == f["id"]]
        else:
            assert f["read_on"] and f["licence_note"]
    assert len(by_id["nist-csf-2.0"]["items"]) == 6 + 22 and len(by_id["mitre-atlas"]["items"]) == 16 + 170
    assert "deprecated" in by_id["mitre-atlas"]["gaps"] and "No AI event or alert is mapped" in by_id["mitre-atlas"]["gaps"]
    assert len(by_id["owasp-llm-2025"]["items"]) == 10 and len(by_id["owasp-agentic-2026"]["items"]) == 10
    every = {r["id"] for r in rules.catalog()["rules"]}
    assert set(cat["rules_without_a_link"]) == every - {x["rule"] for x in cat["links"]}
    text = str(cat).lower()
    assert "compliant" not in text and "certified" not in text and "states conformance" in text
    assert frameworks.catalog()["version"] == cat["version"]


def test_a_person_reviews_a_proposed_link_and_it_stays_an_opinion(tenant_a, tenant_b):
    tenant_a.seed()
    tenant_b.seed()
    body = {"rule": "AI-04", "framework": "owasp-llm-2025", "item": "LLM02:2025", "decision": "accepted",
            "reason": "The rule's condition is the disclosure case this item names."}
    assert tenant_a.post("/ai/frameworks/links/review", body, role="analyst").status_code == 403
    assert tenant_a.post("/ai/frameworks/links/review", {**body, "item": "LLM99:2025"}, role="approver").status_code == 404
    assert tenant_a.post("/ai/frameworks/links/review", {**body, "reason": "ok"}, role="approver").status_code == 422
    done = tenant_a.post("/ai/frameworks/links/review", body, role="approver")
    assert done.status_code == 201, done.text
    assert done.json()["status"] == "accepted_by_reviewer" and done.json()["evidence_status"] == "none"
    cat = tenant_a.get("/ai/frameworks").json()
    assert cat["reviewed_links"] == 1 and cat["verified_links"] == 0 and "conformance" in cat["note"]
    assert "No link has been reviewed" not in cat["note"]
    link = next(x for x in cat["links"] if (x["rule"], x["item"]) == ("AI-04", "LLM02:2025"))
    assert link["reviewer"] == str(tenant_a.users["approver"]) and link["reviewed_at"]
    assert sum(1 for x in cat["links"] if x["status"] == "proposed") == len(cat["links"]) - 1
    # A later decision is a new row; the earlier one stays. Another tenant sees none of it.
    assert tenant_a.post("/ai/frameworks/links/review", {**body, "decision": "rejected"}, role="approver").json()["status"] == "rejected_by_reviewer"
    other = tenant_b.get("/ai/frameworks").json()
    assert other["reviewed_links"] == 0 and "No link has been reviewed" in other["note"]
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM ai_framework_link_reviews") == 2
        with pytest.raises(Exception, match="permission denied"):
            c.exec_driver_sql("UPDATE ai_framework_link_reviews SET decision = 'accepted'")
    # A review belongs to the catalog version it was made for: under another version the link is proposed again.
    with tenant_a.conn() as c:
        latest = frameworks.latest_reviews(c)
    stale = {k: {**v, "catalog_version": "ai-frameworks-earlier"} for k, v in latest.items()}
    again = next(x for x in frameworks.catalog(stale)["links"] if (x["rule"], x["item"]) == ("AI-04", "LLM02:2025"))
    assert again["status"] == "proposed" and again["earlier_review"] == {"catalog_version": "ai-frameworks-earlier", "decision": "rejected"}


def test_atlas_identifiers_are_the_recorded_derived_file_and_links_point_at_listed_techniques(tenant_a):
    import hashlib
    import json
    from pathlib import Path
    d = Path(__file__).parent.parent / "fixtures/public/atlas"
    meta = json.loads((d / "SNAPSHOT.json").read_text())
    body = (d / meta["file"]).read_bytes()
    assert hashlib.sha256(body).hexdigest() == meta["sha256"] and "DERIVED" in meta["note"] and "Apache License" in meta["license"]
    data = json.loads(body)
    # Identifiers and names only: no description, mitigation or case study travels with the file.
    assert {k for t in data["techniques"] for k in t} == {"id", "name", "tactics", "specializes"} and set(data) == {
        "source", "version", "tactics", "techniques"}
    atlas = next(f for f in tenant_a.get("/ai/frameworks").json()["frameworks"] if f["id"] == "mitre-atlas")
    assert atlas["version"] == data["version"] == "5.6.0"
    items = {i["id"]: i for i in atlas["items"]}
    tactics = {t["id"] for t in data["tactics"]}
    # The tactic names shown are the file's, not a second copy kept in code.
    assert all(items[t["id"]]["title"] == t["name"] for t in data["tactics"]) and len(tactics) == 16
    assert tactics <= set(items) and len(tactics) == 16
    for t in data["techniques"]:
        shown = items[t["id"]]
        assert shown["kind"] == ("sub-technique" if t["specializes"] else "technique") and set(shown["tactics"]) <= tactics
        # Every technique belongs to a tactic itself or through the technique it specializes.
        assert t["tactics"] or items[t["specializes"]]["tactics"]
    assert items["AML.T0051.001"]["title"] == "LLM Prompt Injection: Indirect" and items["AML.T0080.000"]["specializes"] == "AML.T0080"
    links = [x for x in tenant_a.get("/ai/frameworks").json()["links"] if x["framework"] == "mitre-atlas"]
    assert len(links) == 6 and all(x["status"] == "proposed" and x["evidence_status"] == "none" and x["item"] in items for x in links)
