"""Sector profiles: sixteen labelled templates, three exercised with synthetic records."""
from packages.aigov import sectors
from packages.core.db import scalar

EXERCISED = {"healthcare", "information-technology", "transportation"}


def test_sixteen_profiles_are_labelled_and_only_tested_ones_are_called_exercised(tenant_a):
    cat = tenant_a.get("/ai/sectors").json()
    assert len(cat["items"]) == 16 and len({p["id"] for p in cat["items"]}) == 16 and len({p["name"] for p in cat["items"]}) == 16
    assert {p["id"] for p in cat["items"] if p["status"] == "exercised"} == EXERCISED == set(sectors.EXERCISES)
    for p in cat["items"]:
        assert p["label"] == "proposed, synthetic" and p["name"].endswith("Sector") and p["exercise"]
        assert p["service_classes"] and p["safety_constraints"] and p["suggested_evidence"] and p["resilience_indicators"]
        assert (p["exercise_uses"] is not None) == (p["status"] == "exercised")
    assert "Not requirements" in cat["note"] and cat["names_source"].startswith("https://www.cisa.gov/")
    ot = {"chemical", "critical-manufacturing", "dams", "emergency-services", "energy", "nuclear", "water"}
    assert all(any("observation-only" in c for c in p["safety_constraints"]) for p in cat["items"] if p["id"] in ot)


def test_healthcare_exercise_withholds_the_fictitious_record_with_one_reason(tenant_a):
    tenant_a.seed()
    with tenant_a.conn() as c:
        out = sectors.exercise_healthcare(c, tenant_a.id, tenant_a.users["analyst"], "SHADOW")
        assert out["permitted"] == ["clinic-handbook"] and out["synthetic"] is True
        assert out["withheld"] == [{"document_ref": "patient-note-fictitious-001", "reason": "not_available"}]
        assert scalar(c, "SELECT count(*) FROM ai_documents WHERE data_label <> 'synthetic'") == 0
        stored = scalar(c, "SELECT withheld->0->>'reason' FROM ai_retrieval_checks ORDER BY created_at DESC LIMIT 1")
    assert stored == "agent_not_permitted"                      # the real reason stays server-side


def test_information_technology_exercise_separates_a_declared_fallback_from_none(tenant_a):
    tenant_a.seed()
    with tenant_a.conn() as c:
        out = sectors.exercise_information_technology(c, tenant_a.id, tenant_a.users["analyst"], "SHADOW")
        sims = scalar(c, "SELECT count(*) FROM ai_simulations")
    assert out["tasks"] == {"triage-tickets": {"state": "degraded", "lost_destinations": ["provider-primary"]},
                            "summarize-changes": {"state": "degraded", "lost_destinations": ["provider-primary"]}}
    assert out["destinations_left"] == {"desk-grant-summary": [], "desk-grant-triage": ["provider-fallback"]}
    assert out["unknowns"] and sims == 0 and "not known" in out["what_this_shows"]


def test_transportation_exercise_gives_every_fixture_request_its_expected_outcome(tenant_a):
    tenant_a.seed()
    with tenant_a.conn() as c:
        out = sectors.exercise_transportation(c, tenant_a.id, tenant_a.users["analyst"], "SHADOW")
    assert out["as_expected"] is True and len(out["decisions"]) >= 5
    assert {d["outcome"] for d in out["decisions"]} >= {"ALLOW", "DENY"}
