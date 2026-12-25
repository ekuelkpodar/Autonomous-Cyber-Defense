"""Integration contracts: fixture documents validated record by record, nothing stored, off by default; and the
inert proposal export."""
import json
from pathlib import Path

import pytest

from apps.api.settings import get_settings
from packages.aigov import integrations
from packages.aigov.service import AiError
from packages.core.db import scalar

FIX = Path(__file__).resolve().parents[1] / "fixtures/synthetic/integrations"
EXPECT = {      # file -> (accepted, reasons of the rejected records)
    "network_dynamics_measures": (1, ["duplicate key", "unit"]),
    "ci_intelligence_indicators": (1, ["sector_id: not one of"]),
    "regulatory_graph_obligations": (1, ["source_url"]),
    "ai_incident_references": (1, ["evidence_status"]),
    "cloud_ontology_resources": (2, ["as_of"]),
}


class enabled:
    def __init__(self, tenant):
        self.app = tenant.client.app

    def __enter__(self):
        s = get_settings().model_copy(update={"integrations_enabled": True})
        self.app.dependency_overrides[get_settings] = lambda: s

    def __exit__(self, *a):
        self.app.dependency_overrides.pop(get_settings, None)


def doc(name, slug):
    return {**json.loads((FIX / f"{name}.json").read_text()), "tenant_ref": slug}


@pytest.mark.parametrize("name", sorted(EXPECT))
def test_fixture_adapter_accounts_for_every_record(name):
    out = integrations.read(doc(name, "tenant-x"), "tenant-x")
    accepted, reasons = EXPECT[name]
    assert len(out["accepted"]) == accepted and out["received"] == accepted + len(reasons) == len(out["accepted"]) + len(out["rejected"])
    assert all(want in got["reason"] for want, got in zip(reasons, out["rejected"], strict=True)), out["rejected"]
    assert out["stored"] == 0 and out["data_label"] == "synthetic"
    assert all(r["evidence_status"] in ("declared", "observed", "inferred", "simulated") for r in out["accepted"])


def test_same_resource_name_in_two_accounts_stays_two_records():
    out = integrations.read(doc("cloud_ontology_resources", "t"), "t")
    assert [r["key"] for r in out["accepted"]] == [["aws", "synthetic-account-a", "bucket-shared-name"],
                                                   ["aws", "synthetic-account-b", "bucket-shared-name"]]


def test_a_key_is_compared_as_a_value_and_what_a_record_could_not_keep_is_rejected():
    env = {"contract": "ci-intelligence-indicators", "contract_version": "0.1", "tenant_ref": "t", "source_system": "fixture",
           "data_label": "synthetic", "generated_at": "2026-12-01T00:00:00Z"}
    rec = {"evidence_status": "declared", "sector_id": "energy", "indicator": "synthetic-indicator", "value": 1.0, "unit": "count",
           "source_ref": "fixture"}
    # The same instant written with another offset is the same record, not a second one.
    out = integrations.read({**env, "records": [{**rec, "as_of": "2026-12-01T12:00:00Z"}, {**rec, "as_of": "2026-12-01T13:00:00+01:00"},
                                                {**rec, "as_of": "2026-12-01T13:00:00Z"}]}, "t")
    assert len(out["accepted"]) == 2 and [r["reason"].split(" [")[0] for r in out["rejected"]] == ["duplicate key"]
    assert out["accepted"][0]["key"] == ["energy", "synthetic-indicator", "2026-12-01T12:00:00+00:00"]
    # A sector id of any length, and an address that runs over a line, are not records this platform would keep.
    out = integrations.read({**env, "records": [{**rec, "as_of": "2026-12-01T12:00:00Z", "sector_id": "e" * 101}]}, "t")
    assert out["accepted"] == [] and out["rejected"][0]["reason"].startswith("sector_id")
    reg = {"evidence_status": "declared", "obligation_ref": "FIXTURE-1", "jurisdiction": "synthetic", "title": "Synthetic item",
           "source_version": "1"}
    out = integrations.read({**env, "contract": "regulatory-graph-obligations", "records": [
        {**reg, "source_url": "https://example.invalid/a"}, {**reg, "obligation_ref": "FIXTURE-2", "source_url": "https://example.invalid/a\nX: y"},
        {**reg, "obligation_ref": "FIXTURE-3", "source_url": "https://" + "a" * 600},
        {**reg, "obligation_ref": "FIXTURE-4", "source_url": "https://user:secret@example.invalid/a"},
        {**reg, "obligation_ref": "FIXTURE-5", "source_url": "https://example.invalid/\u200b"},
        {**reg, "obligation_ref": "FIXTURE-6", "source_url": "https://" + "a" * 492},
        {**reg, "obligation_ref": "FIXTURE-7", "source_url": "https://example.invalid:8443/a?to=a@b#c"},
        {**reg, "obligation_ref": "FIXTURE-8", "source_url": "https://example.invalid?to=a@b"},
        {**reg, "obligation_ref": "FIXTURE-9", "source_url": "https://[2001:db8::1]/a"},
        {**reg, "obligation_ref": "FIXTURE-10", "source_url": "https://h<script>/x"},
        {**reg, "obligation_ref": "FIXTURE-11", "source_url": "https://?/x"},
        {**reg, "obligation_ref": "FIXTURE-12", "source_url": "https://example.invalid:notaport/x"}]}, "t")
    assert [r["obligation_ref"] for r in out["accepted"]] == ["FIXTURE-1", "FIXTURE-6", "FIXTURE-7", "FIXTURE-8", "FIXTURE-9"]
    assert [r["reason"].split(":")[0] for r in out["rejected"]] == ["source_url"] * 7


@pytest.mark.parametrize("change,code", [
    ({"tenant_ref": "someone-else"}, "tenant_mismatch"), ({"contract_version": "1.0"}, "unsupported_version"),
    ({"contract": "live-control-channel"}, "unknown_contract"), ({"fetch_url": "https://example.invalid"}, "invalid_envelope"),
    ({"generated_at": "2026-12-01T12:00:00"}, "invalid_envelope"),
])
def test_a_document_for_another_tenant_version_or_contract_is_refused_whole(change, code):
    with pytest.raises(AiError) as e:
        integrations.read({**doc("ai_incident_references", "t"), **change}, "t")
    assert e.value.code == code
    assert integrations.read({**doc("ai_incident_references", "t"), "contract_version": "0.9"}, "t")["document_version"] == "0.9"   # same major


def test_integrations_are_off_by_default_and_store_nothing_when_on(tenant_a):
    tenant_a.seed()
    cat = tenant_a.get("/ai/integrations").json()
    assert cat["enabled"] is False and len(cat["contracts"]) == 5 and all("unconfirmed" in c["status"] for c in cat["contracts"])
    assert all(c["missing_information"] and c["direction"] == "inbound, read-only" for c in cat["contracts"])
    body = doc("ai_incident_references", tenant_a.slug)
    off = tenant_a.post("/ai/integrations/documents/check", body, role="analyst")
    assert off.status_code == 409 and off.json()["error"]["code"] == "integrations_disabled"
    with tenant_a.conn() as c:
        before = scalar(c, "SELECT (SELECT count(*) FROM audit_log WHERE decision IS DISTINCT FROM 'deny') + (SELECT count(*) FROM alerts) + (SELECT count(*) FROM incidents)")
    with enabled(tenant_a):
        assert tenant_a.post("/ai/integrations/documents/check", body, role="viewer").status_code == 403
        out = tenant_a.post("/ai/integrations/documents/check", body, role="analyst")
        assert out.status_code == 200 and len(out.json()["accepted"]) == 1 and out.json()["stored"] == 0
        wrong = tenant_a.post("/ai/integrations/documents/check", {**body, "tenant_ref": "other"}, role="analyst")
        assert wrong.status_code == 422 and wrong.json()["error"]["code"] == "tenant_mismatch"
    with tenant_a.conn() as c:                      # only the viewer's refused attempt is audited
        assert before == scalar(c, "SELECT (SELECT count(*) FROM audit_log WHERE decision IS DISTINCT FROM 'deny') + (SELECT count(*) FROM alerts) + (SELECT count(*) FROM incidents)")


def test_proposal_export_is_inert_reads_only_and_stays_inside_the_tenant(tenant_a, tenant_b):
    tenant_a.seed()
    tenant_b.seed()
    plan = tenant_a.post("/plans", {
        "action_type": "create_ticket", "target_asset_ids": [tenant_a.asset_id("demo-web-01")], "rationale": "Synthetic export test rationale.",
        "expected_outcome": "A ticket is drafted in simulation.", "rollback_description": "No external change is made; nothing to roll back.",
        "idempotency_key": "export-test-0001"})
    assert plan.status_code in (200, 201), plan.text
    pid = plan.json()["id"]
    assert tenant_a.get(f"/ai/integrations/aegis-t2a/proposals/{pid}").status_code == 409             # off by default
    with tenant_a.conn() as c:
        before = scalar(c, "SELECT md5(string_agg(to_jsonb(p)::text, '')) FROM action_plans p")
        audits = scalar(c, "SELECT count(*) FROM audit_log")
    with enabled(tenant_a):
        out = tenant_a.get(f"/ai/integrations/aegis-t2a/proposals/{pid}").json()
        # No slot for a token or a dispatch instruction, not even an empty one.
        assert out["inert"] is True and not {"execution_token", "dispatch", "token", "endpoint"} & set(out)
        assert "was not simulated" in out["notice"] and "No accepted review of it is on record" in out["notice"] and out["simulation"] == "not_simulated"
        assert out["target_asset_refs"] == ["demo-web-01"] and out["review"] == "not_reviewed" and out["tenant_ref"] == tenant_a.slug
        assert "Synthetic export test" not in json.dumps(out) and len(out["rationale_sha256"]) == 64
        assert out == tenant_a.get(f"/ai/integrations/aegis-t2a/proposals/{pid}").json()
        assert tenant_b.get(f"/ai/integrations/aegis-t2a/proposals/{pid}").status_code == 404
    with tenant_a.conn() as c:
        assert before == scalar(c, "SELECT md5(string_agg(to_jsonb(p)::text, '')) FROM action_plans p")
        assert audits == scalar(c, "SELECT count(*) FROM audit_log")
    fields = set(integrations.Proposal.model_fields)
    assert not [f for f in fields if any(w in f for w in ("url", "endpoint", "secret", "credential", "command", "callback"))]
    assert not [f for f in fields if any(w in f for w in ("token", "dispatch", "execut"))]


def test_an_exported_plan_is_reviewed_only_once_a_person_reviewed_it(tenant_a):
    tenant_a.seed()
    new = {"action_type": "recommend_isolation_review", "target_asset_ids": [tenant_a.asset_id("demo-web-01")], "rationale": "Synthetic export review test.",
           "expected_outcome": "A ticket is drafted in simulation.", "rollback_description": "No external change is made; nothing to roll back.",
           "idempotency_key": "export-test-0002"}
    plan = tenant_a.post("/plans", new, role="tenant_admin").json()            # an author who also holds the review permission
    plan = tenant_a.post(f"/plans/{plan['id']}/simulate", role="tenant_admin").json()
    assert plan["state"] == "REVIEW_REQUIRED" and plan["approval_digest"]
    url = f"/ai/integrations/aegis-t2a/proposals/{plan['id']}"
    with enabled(tenant_a):
        # Simulated and waiting for its review: the plan carries a digest, and nobody has reviewed it.
        waiting = tenant_a.get(url).json()
        assert (waiting["simulation"], waiting["review"]) == ("simulated", "not_reviewed") and "No accepted review of it is on record" in waiting["notice"]
        # The author tries to review their own plan, with the right digest. The attempt is refused and kept on record;
        # a refused attempt is not a review.
        own = tenant_a.post(f"/plans/{plan['id']}/review", {"decision": "approve", "digest": plan["approval_digest"]}, role="tenant_admin")
        with tenant_a.conn() as c:
            assert scalar(c, "SELECT outcome FROM plan_reviews WHERE plan_id = CAST(:p AS uuid)", p=plan["id"]).startswith("refused")
        assert own.status_code in (403, 409), own.text
        assert tenant_a.get(url).json() == waiting
        r = tenant_a.post(f"/plans/{plan['id']}/review", {"decision": "approve", "digest": plan["approval_digest"]}, role="approver")
        assert r.status_code == 200, r.text
        done = tenant_a.get(url).json()
        assert done["review"] == "reviewed" and "review of the proposal and its simulation only" in done["notice"]
        assert "authorizes nothing" in done["notice"] and done["content_sha256"] != waiting["content_sha256"]
        assert tenant_a.get("/ai/integrations/aegis-t2a/proposals/not-an-id").status_code == 422
