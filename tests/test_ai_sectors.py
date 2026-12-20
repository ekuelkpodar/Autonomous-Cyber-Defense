"""Sector profiles: sixteen labelled templates, all exercised with synthetic records."""
from packages.aigov import sectors
from packages.core.db import scalar

EXERCISED = {"healthcare", "information-technology", "transportation", "communications", "commercial-facilities", "emergency-services",
             "food-and-agriculture", "chemical", "critical-manufacturing", "defense-industrial-base", "government-facilities",
             "financial-services", "dams", "nuclear", "energy", "water"}
TEMPLATES: set[str] = set()


def test_sixteen_profiles_are_labelled_and_only_tested_ones_are_called_exercised(tenant_a):
    cat = tenant_a.get("/ai/sectors").json()
    assert len(cat["items"]) == 16 and len({p["id"] for p in cat["items"]}) == 16 and len({p["name"] for p in cat["items"]}) == 16
    assert {p["id"] for p in cat["items"] if p["status"] == "exercised"} == EXERCISED == set(sectors.EXERCISES)
    for p in cat["items"]:
        assert p["label"] == "proposed, synthetic" and p["name"].endswith("Sector") and p["exercise"]
        assert p["service_classes"] and p["safety_constraints"] and p["suggested_evidence"] and p["resilience_indicators"]
        assert (p["exercise_uses"] is not None) == (p["status"] == "exercised")
    assert {p["id"] for p in cat["items"] if p["status"] == "template"} == TEMPLATES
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


def run(tenant, sector, mode="SHADOW"):
    tenant.seed()
    with tenant.conn() as c:
        return sectors.EXERCISES[sector](c, tenant.id, tenant.users["analyst"], mode)


def states(out):
    return {task: (t["state"], t["usable_before"], t["usable_after"]) for task, t in out["tasks"].items()}


def test_communications_exercise_does_not_count_a_provider_under_review_as_a_fallback(tenant_a):
    out = run(tenant_a, "communications")
    assert out["approved_destinations_left"] == {"noc-grant-customer": [], "noc-grant-status": ["carrier-second"]}
    assert {t: v["lost_destinations"] for t, v in out["tasks"].items()} == {
        "draft-customer-message": ["carrier-primary"], "draft-status-notice": ["carrier-primary"]}
    assert out["unknowns"] and "not known" in out["what_this_shows"]


def test_commercial_facilities_exercise_shows_which_task_has_no_tool_left(tenant_a):
    out = run(tenant_a, "commercial-facilities")
    assert out["tools_left"] == {"bldg-grant-comfort": ["bms-reader-standby"], "bldg-grant-energy": []}
    assert all(v["lost_tools"] == ["bms-reader"] and v["state"] == "degraded" for v in out["tasks"].values())
    assert "nothing connects to a building system" in out["what_this_shows"]


def test_emergency_services_exercise_separates_a_shared_task_from_one_held_by_the_paused_assistant(tenant_a):
    out = run(tenant_a, "emergency-services")
    assert states(out) == {"summarize-call-queue": ("met", 2, 1), "draft-shift-handover": ("unmet", 1, 0)}
    assert "a human dispatcher decides" in out["what_this_shows"]


def test_food_and_agriculture_exercise_follows_who_delegated(tenant_a):
    out = run(tenant_a, "food-and-agriculture")
    assert states(out) == {"plan-supplier-orders": ("met", 2, 1), "draft-recall-notice": ("unmet", 1, 0)}
    assert "says nothing about a supplier" in out["what_this_shows"]


def test_chemical_exercise_returns_each_procedure_with_its_source_label_and_verifies_nothing(tenant_a):
    out = run(tenant_a, "chemical")
    assert out["permitted"] == [{"document": "procedure-startup", "version": "4", "trust_label": "trusted"},
                                {"document": "procedure-forwarded-copy", "version": "1", "trust_label": "unknown"}]
    assert out["documents_with_a_stated_digest"] == ["procedure-startup"] and out["documents"] == 2
    assert "none is verified" in out["what_this_shows"]


def test_critical_manufacturing_exercise_shows_an_approval_that_no_longer_matches(tenant_a):
    out = run(tenant_a, "critical-manufacturing")
    assert out["before"]["approval_matches_digest"] is True and "digest_changed_since_approval" not in out["before"]["flags"]
    assert out["after"]["approval_matches_digest"] is False and "digest_changed_since_approval" in out["after"]["flags"]
    assert out["after"]["approval_state"] == "approved" and out["digest_basis"] == "declared"       # reported, not blocked or verified


def test_defense_industrial_base_exercise_refuses_the_same_request_after_revocation(tenant_a):
    out = run(tenant_a, "defense-industrial-base")
    assert out["before_revocation"] == {"outcome": "ALLOW", "reasons": ["within_delegation"]}
    assert out["after_revocation"] == {"outcome": "DENY", "reasons": ["delegation_revoked"]}
    assert out["history"] == ["recorded", "revoked"] and "only a runtime that asks" in out["what_this_shows"]


def test_government_facilities_exercise_refuses_an_ended_delegation_and_the_shadow_rule_lists_it(tenant_a):
    out = run(tenant_a, "government-facilities")
    assert out["outcome"] == "DENY" and out["reasons"] == ["delegation_expired"]
    assert out["rule"]["id"] == "AI-03" and out["rule"]["status"] == "shadow" and out["rule"]["state"] == "findings"
    assert len(out["rule"]["findings"]) == 1
    with tenant_a.conn() as c:                                  # shadow: the rule wrote no alert of its own
        assert scalar(c, "SELECT count(*) FROM alerts WHERE rule_id ILIKE 'ai-03%'") == 0


def test_financial_services_exercise_holds_the_message_and_the_requester_cannot_release_it(tenant_a):
    out = run(tenant_a, "financial-services")
    assert out["payment_instruction_change"] == {"outcome": "DENY", "reasons": ["payment_instruction_change_prohibited"]}
    assert out["message_to_new_contact"] == {"outcome": "REQUIRE_REVIEW", "reasons": ["new_destination_needs_review"]}
    assert out["requester_reviewing_own_request"] == "self_review"
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM ai_reviews WHERE status = 'pending'") == 1
        assert scalar(c, "SELECT count(*) FROM ai_fixture_effects") == 0                              # SHADOW: nothing ran, even locally


def test_dams_exercise_keeps_a_control_unknown_until_a_second_person_accepts_the_evidence(tenant_a):
    with tenant_a.conn() as c:
        out = sectors.exercise_dams(c, tenant_a.id, tenant_a.users["analyst"], "SHADOW")
        assert out["before_submission"]["status"] == "not_assessed"
        assert out["after_submission"] == {"status": "unknown", "reason": "1 evidence item(s) await review"}
        assert out["link_review_status"] == "pending" and out["accepted_links"] == 0
        assert scalar(c, "SELECT count(*) FROM controls WHERE data_label <> 'synthetic'") == 0
        assert scalar(c, "SELECT count(*) FROM evidence WHERE classification <> 'synthetic' OR content_path IS NOT NULL") == 0
    assert [x["status"] for x in tenant_a.get("/controls").json()["items"]] == ["unknown"]


def test_nuclear_exercise_refuses_undated_evidence_and_a_review_by_the_submitter(tenant_a):
    with tenant_a.conn() as c:
        out = sectors.exercise_nuclear(c, tenant_a.id, tenant_a.users["analyst"], "SHADOW")
        assert out["record_without_validity_period"] == "validity_required"
        assert out["submitter_reviewing_own_evidence"] == "self_review_refused" and out["link_review_status"] == "pending"
        assert out["control"]["status"] == "unknown"
        assert scalar(c, "SELECT count(*) FROM control_evidence") == 1
        assert scalar(c, """SELECT count(*) FROM audit_log WHERE action = 'control_evidence.review' AND decision = 'deny'
                            AND reason = 'reviewer is the submitter'""") == 1


def test_energy_exercise_leaves_a_simulated_plan_waiting_when_its_author_approves(tenant_a):
    with tenant_a.conn() as c:
        out = sectors.exercise_energy(c, tenant_a.id, tenant_a.users["analyst"], "SHADOW")
        assert out["simulated"] == {"state": "REVIEW_REQUIRED", "executed": False, "external_changes": "none",
                                    "affected_services": ["Outage coordination (synthetic)"]}
        assert out["author_approving_own_plan"] == "refused_same_actor" and out["state_after"] == "REVIEW_REQUIRED"
        assert scalar(c, "SELECT count(*) FROM action_plans WHERE state IN ('APPROVED', 'VERIFIED_SIMULATION')") == 0
        assert scalar(c, "SELECT count(*) FROM audit_log WHERE action = 'plan.review_refused' AND decision = 'deny'") == 1


def test_water_exercise_denies_a_plan_on_an_ot_asset_and_names_the_services_of_the_other(tenant_a):
    with tenant_a.conn() as c:
        out = sectors.exercise_water(c, tenant_a.id, tenant_a.users["analyst"], "SHADOW")
        assert out["plan_naming_ot_asset"] == {"state": "DENIED", "rule": "safety_observation_only"}
        assert out["plan_naming_service_workload"] == {"state": "REVIEW_REQUIRED", "executed": False, "external_changes": "none",
                                                       "affected_services": ["Customer service (synthetic)"]}
        assert scalar(c, "SELECT simulation_summary IS NULL FROM action_plans WHERE state = 'DENIED'") is True
        assert scalar(c, """SELECT count(*) FROM assets WHERE safety_class = 'ot' AND NOT (tags @> '["synthetic"]')""") == 0


def test_every_exercise_uses_only_synthetic_records_and_can_be_run_twice(tenant_a):
    tenant_a.seed()
    for sector in sorted(EXERCISED - {"transportation"}):
        for _ in range(2):
            with tenant_a.conn() as c:
                out = sectors.EXERCISES[sector](c, tenant_a.id, tenant_a.users["analyst"], "SHADOW")
            assert out["synthetic"] is True and out["what_this_shows"], sector
    with tenant_a.conn() as c:
        for table in ("ai_agents", "ai_tools", "ai_destinations", "ai_delegations", "ai_documents", "ai_components"):
            assert scalar(c, f"SELECT count(*) FROM {table} WHERE data_label <> 'synthetic'") == 0, table
