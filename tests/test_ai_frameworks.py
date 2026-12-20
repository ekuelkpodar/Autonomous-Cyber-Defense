"""Framework reference records: identifiers only, proposed links only, no claim of conformance."""
from packages.aigov import frameworks, rules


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
    assert by_id["nist-csf-2.0"]["identifiers"] == "not_loaded" and by_id["mitre-atlas"]["identifiers"] == "not_loaded"
    assert len(by_id["owasp-llm-2025"]["items"]) == 10 and len(by_id["owasp-agentic-2026"]["items"]) == 10
    every = {r["id"] for r in rules.catalog()["rules"]}
    assert set(cat["rules_without_a_link"]) == every - {x["rule"] for x in cat["links"]}
    text = str(cat).lower()
    assert "compliant" not in text and "certified" not in text and "states conformance" in text
    assert frameworks.catalog()["version"] == cat["version"]
