"""AI security domain registry and coverage: states are derived from named controls, never typed in."""
from collections import Counter

from packages.aigov import domains, rules
from tests.test_ai_governance import seed


def test_the_registry_holds_twenty_domains_of_four_and_claims_nothing_without_a_test_file_or_rule():
    cats = domains.registry()
    assert len(cats) == 80 and len({c["id"] for c in cats}) == 80 and len({c["name"] for c in cats}) == 80
    assert Counter(c["domain_id"] for c in cats) == {f"D{i:02d}": 4 for i in range(1, 21)}
    rule_ids = {r["id"] for r in rules.catalog()["rules"]}
    for key, (dim, what, evidence, _dep, limitation) in domains.CONTROLS.items():
        assert dim in domains.DIMENSIONS and what and limitation, key
        assert evidence and all((domains.ROOT / e).is_file() for e in evidence), key          # the evidence named exists
        if key.startswith("rule."):
            assert key[5:] in rule_ids, key
    used = {c["key"] for cat in cats for c in cat["controls"]}
    assert used == set(domains.CONTROLS)                                                      # no control is defined and left unused
    top = domains.STATES.index(domains.CEILING)
    for c in cats:
        assert set(c["coverage"]) == set(domains.DIMENSIONS) and c["known_limitations"]
        for dim, v in c["coverage"].items():
            assert v["state"] in domains.STATES and domains.STATES.index(v["state"]) <= top, (c["id"], dim)
            if dim in ("detection", "prevention", "containment", "recovery"):
                assert (v["state"] == "UNMAPPED") == (v["controls"] == []), (c["id"], dim)     # a state above UNMAPPED names its controls
        assert c["coverage"]["operational_approval"]["state"] == "UNKNOWN" and c["responsible_owner"] is None and c["residual_risk"] is None
        assert all(r["status"] in ("proposed", "accepted_by_reviewer", "rejected_by_reviewer", "not_in_version_in_use") for r in c["framework_references"])
        # Autonomy follows what is tested: containment before prevention before detection, else observe only.
        want = ("A4" if c["coverage"]["containment"]["controls"] else "A3" if c["coverage"]["prevention"]["controls"]
                else "A1" if c["coverage"]["detection"]["state"] == domains.CEILING else "A0")
        assert c["permitted_autonomy"] == want
    by_name = {c["name"]: c for c in cats}
    assert by_name["Jailbreaking"]["coverage"]["detection"]["state"] == "UNMAPPED" and by_name["Jailbreaking"]["permitted_autonomy"] == "A0"
    tool = by_name["Unauthorized tool usage"]["coverage"]
    assert [tool[d]["state"] for d in ("detection", "prevention", "containment", "recovery")] == ["FIXTURE_TESTED"] * 4


def test_a_rule_that_is_not_evaluated_gives_planned_never_tested(monkeypatch):
    real = rules.catalog()
    monkeypatch.setattr(rules, "catalog", lambda: {**real, "rules": [{**r, "status": "not_evaluated"} if r["id"] == "AI-07" else r for r in real["rules"]]})
    c = next(c for c in domains.registry() if c["name"] == "Memory poisoning")
    assert next(x for x in c["controls"] if x["key"] == "rule.AI-07")["state"] == "PLANNED"
    assert c["coverage"]["detection"]["state"] == "PLANNED" and "rule.AI-07" not in c["coverage"]["evaluation"]["controls"]


def test_coverage_shows_denominators_filters_and_what_a_tenant_has_not_sent(tenant_a, tenant_b):
    empty = tenant_b.get("/ai/coverage/domains").json()
    assert empty["categories_total"] == 80 and empty["shown"] == 80 and empty["highest_state_claimed"] == "FIXTURE_TESTED"
    assert all(sum(by.values()) == 80 for by in empty["summary"].values())                     # every dimension accounts for all 80
    assert empty["summary"]["operational_approval"] == {"UNKNOWN": 80} and "no single coverage figure" in empty["note"]
    assert empty["tenant_records_received"]["decisions"] is False
    tool = next(c for c in empty["categories"] if c["name"] == "Unauthorized tool usage")
    assert "requests sent to the decision service" in tool["tenant"]["note"]                   # tested here, but this tenant sent nothing
    seed(tenant_a)
    full = tenant_a.get("/ai/coverage/domains").json()
    assert full["tenant_records_received"]["decisions"] is True
    assert next(c for c in full["categories"] if c["name"] == "Unauthorized tool usage")["tenant"]["note"] is None
    d7 = tenant_a.get("/ai/coverage/domains?domain=D07").json()
    assert d7["shown"] == 4 and {c["domain"] for c in d7["categories"]} == {"AI agent security"} and d7["categories_total"] == 80
    gaps = tenant_a.get("/ai/coverage/domains?dimension=detection&state=UNMAPPED").json()
    assert gaps["shown"] == gaps["summary"]["detection"]["UNMAPPED"] > 30
    for bad in ("?dimension=detection", "?dimension=x&state=UNMAPPED", "?domain=D21", "?dimension=detection&state=GOOD",
                "?dimension=&state=", "?dimension=&state=UNMAPPED", "?dimension=detection&state="):      # an empty value is not "no filter"
        assert tenant_a.get("/ai/coverage/domains" + bad).status_code == 422, bad
