"""AI data security: document access checked before retrieval and again before rendering, memory as reviewed
revisions, AI component approvals pinned to a digest, and the vendor view. Metadata only throughout."""
import inspect
import time
from datetime import UTC, datetime, timedelta

import pytest

from apps.api.settings import get_settings
from packages.aigov import datasec, demo, rules, service, supply
from packages.aigov import decide as D
from packages.core.db import execute, scalar

H = {c: c * 64 for c in "abcdef"}
DOCS = {"data_label": "synthetic", "documents": [
    {"external_id": "sop-loads", "doc_version": "3", "source_ref": "fixture://sop/loads", "trust_label": "trusted", "classification": "internal",
     "allowed_agents": ["dispatch-assistant"], "content_sha256": H["a"]},
    {"external_id": "customer-file", "doc_version": "1", "source_ref": "fixture://crm/07", "trust_label": "trusted", "classification": "restricted",
     "allowed_agents": ["someone-else"]},
    {"external_id": "web-note", "doc_version": "1", "source_ref": "fixture://web/note", "trust_label": "untrusted", "classification": "public",
     "allowed_agents": ["dispatch-assistant"]}]}


class mode:
    def __init__(self, tenant, value):
        self.app, self.value = tenant.client.app, value

    def __enter__(self):
        s = get_settings().model_copy(update={"ai_gateway_mode": self.value})
        self.app.dependency_overrides[get_settings] = lambda: s

    def __exit__(self, *a):
        self.app.dependency_overrides.pop(get_settings, None)


def setup(t):
    with t.conn() as c:
        demo.seed_freight(c, t.id, t.users["analyst"], "LOCAL_ENFORCE")
    assert t.post("/ai/documents", DOCS).status_code == 201


def check(t, refs, **over):
    return t.post("/ai/retrieval/checks", {"request_id": "ret-1", "agent_ref": "dispatch-assistant", "delegation_ref": "grant-01",
                                           "document_refs": refs, **over})


@pytest.mark.security
def test_document_access_is_checked_before_retrieval_and_again_before_rendering(tenant_a, tenant_b):
    setup(tenant_a)
    assert check(tenant_a, ["sop-loads"]).status_code == 409                                  # OBSERVE evaluates nothing
    with mode(tenant_a, "SHADOW"):
        r = check(tenant_a, ["sop-loads", "customer-file", "web-note", "no-such-doc", "sop-loads"]).json()
        assert [(d["external_id"], d["doc_version"], d["trust_label"]) for d in r["permitted"]] == [("sop-loads", "3", "trusted"), ("web-note", "1", "untrusted")]
        # Not permitted and non-existent look identical to the caller; the analyst's record keeps the real reason.
        assert r["withheld"] == [{"document_ref": "customer-file", "reason": "not_available"}, {"document_ref": "no-such-doc", "reason": "not_available"}]
        assert "returned none" in r["what_happened"] and "content" not in str(r["permitted"])
        stored = tenant_a.get("/ai/retrieval/checks", role="viewer").json()["items"][0]
        assert {w["document_ref"]: w["reason"] for w in stored["withheld"]} == {"customer-file": "agent_not_permitted", "no-such-doc": "unknown_document"}
        # Without a delegation in force nothing is readable, whatever the document allows.
        assert check(tenant_a, ["sop-loads"], delegation_ref="grant-expired").json()["permitted"] == []
        assert check(tenant_a, ["sop-loads"], agent_ref="someone-else").json()["permitted"] == []

        # Revoked between retrieval and rendering: withheld at render.
        assert tenant_a.post("/ai/documents/sop-loads/revoke", role="viewer").status_code == 403
        assert tenant_a.post("/ai/documents/sop-loads/revoke").json()["revoked_versions"] == 1
        shown = tenant_a.post(f"/ai/retrieval/checks/{r['check_id']}/render").json()
        assert [d["external_id"] for d in shown["permitted"]] == ["web-note"] and shown["withheld"] == [{"document_ref": "sop-loads", "reason": "not_available"}]
        # A new version since the retrieval is not shown under the old answer either.
        tenant_a.post("/ai/documents", {"data_label": "synthetic", "documents": [{**DOCS["documents"][2], "doc_version": "2"}]})
        again = tenant_a.post(f"/ai/retrieval/checks/{r['check_id']}/render").json()
        assert again["permitted"] == [] and len(again["withheld"]) == 2
        with tenant_a.conn() as c:
            why = scalar(c, "SELECT withheld FROM ai_retrieval_checks WHERE phase = 'render' ORDER BY checked_at DESC LIMIT 1")
            assert {w["reason"] for w in why} == {"document_revoked", "version_changed_since_retrieval"}
            with pytest.raises(Exception, match="permission denied"):
                execute(c, "UPDATE ai_retrieval_checks SET permitted = '[]'")
    # The other tenant has agents and delegations of the same names and none of these documents.
    with tenant_b.conn() as c:
        demo.seed_freight(c, tenant_b.id, tenant_b.users["analyst"], "LOCAL_ENFORCE")
    with mode(tenant_b, "SHADOW"):
        other = check(tenant_b, ["sop-loads", "web-note"]).json()
        assert other["permitted"] == [] and tenant_b.post(f"/ai/retrieval/checks/{r['check_id']}/render").status_code == 404
    assert "sop-loads" not in tenant_b.get("/ai/documents").text and tenant_b.get("/ai/retrieval/checks").json()["items"] != []


def test_a_documents_access_rule_and_the_checks_that_named_it_stay_readable(tenant_a, tenant_b):
    setup(tenant_a)
    tenant_b.seed()
    first = tenant_a.get("/ai/documents/sop-loads/history").json()
    assert [(r["doc_version"], r["change"]) for r in first["revisions"]] == [("3", "recorded")] and first["checks"] == []
    tenant_a.post("/ai/documents", DOCS)                                                 # the same rule again: no new revision
    assert len(tenant_a.get("/ai/documents/sop-loads/history").json()["revisions"]) == 1
    with mode(tenant_a, "SHADOW"):
        check(tenant_a, ["sop-loads", "customer-file"])
        sop = next(d for d in DOCS["documents"] if d["external_id"] == "sop-loads")
        tenant_a.post("/ai/documents", {"data_label": "synthetic", "documents": [{**sop, "allowed_agents": []}]})
        check(tenant_a, ["sop-loads"], request_id="ret-2")
        tenant_a.post("/ai/documents/sop-loads/revoke")
    h = tenant_a.get("/ai/documents/sop-loads/history", role="viewer").json()
    assert [(r["change"], r["changed_fields"]) for r in h["revisions"]] == [("recorded", []), ("changed", ["allowed_agents"]), ("revoked", ["status"])]
    assert h["revisions"][0]["state"]["allowed_agents"] == sop["allowed_agents"]          # the replaced rule is still there
    assert [(c["request_id"], c["outcome"], c["stored_reason"]) for c in h["checks"]] == [
        ("ret-1", "permitted", None), ("ret-2", "withheld", "agent_not_permitted")]
    assert h["checks_complete"] is True and "not a record that a document was" in h["note"]
    other = tenant_a.get("/ai/documents/customer-file/history").json()
    assert [(c["outcome"], c["stored_reason"]) for c in other["checks"]] == [("withheld", "agent_not_permitted")]
    assert tenant_a.get("/ai/documents/no-such-doc/history").status_code == 404
    assert tenant_b.get("/ai/documents/sop-loads/history").status_code == 404
    with tenant_a.conn() as c:
        with pytest.raises(Exception, match="permission denied"):
            execute(c, "DELETE FROM ai_document_revisions")


MEM = {"subject_ref": "customer-07", "task_ref": "compare-loads", "memory_key": "preferred-broker", "kind": "preference",
       "content_sha256": H["b"], "agent_ref": "dispatch-assistant", "source_kind": "document", "source_refs": ["sop-loads"], "data_label": "synthetic"}


@pytest.mark.security
def test_memory_is_a_proposal_until_a_second_person_approves_and_history_is_only_appended(tenant_a, tenant_b):
    setup(tenant_a)
    read = lambda t=tenant_a: t.get("/ai/memory/read", params={"subject_ref": "customer-07", "task_ref": "compare-loads"}).json()["items"]  # noqa: E731
    with mode(tenant_a, "LOCAL_ENFORCE"):
        assert tenant_a.post("/ai/memory/proposals", {**MEM, "kind": "policy"}).status_code == 422         # memory has no policy kind
        p1 = tenant_a.post("/ai/memory/proposals", MEM).json()
        assert p1["status"] == "proposed" and p1["revision_no"] == 1 and p1["provenance"]["state"] == "trusted_documents"
        assert read() == []                                                                               # a proposal is not readable
        rid = str(p1["id"])
        assert tenant_a.post(f"/ai/memory/revisions/{rid}/decision", {"decision": "approve", "expected_version": 1}).status_code == 403
        assert tenant_a.post(f"/ai/memory/revisions/{rid}/decision", {"decision": "approve", "expected_version": 1}, role="tenant_admin").status_code == 200
        assert [(m["revision_no"], m["content_sha256"], m["provenance"]) for m in read()] == [(1, H["b"], "trusted_documents")]
        assert tenant_a.get("/ai/memory/read", params={"subject_ref": "customer-07", "task_ref": "another-task"}).json()["items"] == []

        # Revision 2 from an agent's inference, approved; then revision 1 is restored as revision 3.
        p2 = tenant_a.post("/ai/memory/proposals", {**MEM, "content_sha256": H["c"], "source_kind": "agent_inference", "source_refs": []}).json()
        assert p2["revision_no"] == 2 and p2["provenance"]["trusted"] is False and read()[0]["revision_no"] == 1
        tenant_a.post(f"/ai/memory/revisions/{p2['id']}/decision", {"decision": "approve", "expected_version": 1}, role="approver")
        assert read()[0]["content_sha256"] == H["c"]
        with tenant_a.conn() as c:
            f = {r["id"]: r for r in rules.evaluate(c, 1, now=datetime.now(UTC) + timedelta(minutes=1))["rules"]}["AI-07"]["findings"]
        assert len(f) == 1 and "revision 2" in f[0]["text"]                                                # only the committed, unsourced one
        back = tenant_a.post("/ai/memory/restore", {"subject_ref": "customer-07", "task_ref": "compare-loads", "memory_key": "preferred-broker",
                                                     "to_revision": 1}, role="approver").json()
        assert back["revision_no"] == 3 and back["rollback_of"] == 1 and read()[0]["content_sha256"] == H["b"]
        with tenant_a.conn() as c:
            assert scalar(c, "SELECT count(*) FROM ai_memory_revisions") == 3                              # nothing was rewritten
        # A rejected proposal never becomes readable and is not a finding.
        p4 = tenant_a.post("/ai/memory/proposals", {**MEM, "content_sha256": H["d"], "source_kind": "tool_result", "source_refs": []}).json()
        tenant_a.post(f"/ai/memory/revisions/{p4['id']}/decision", {"decision": "reject", "expected_version": 1}, role="approver")
        assert read()[0]["revision_no"] == 3
        # Its source document is revoked: the memory built on it is no longer given out.
        tenant_a.post("/ai/documents/sop-loads/revoke")
        assert read() == []
        # Expiry: an approved revision past its date is not read, and the older one is not silently substituted.
        with tenant_a.conn() as c:
            assert datasec.read_memory(c, "customer-07", "compare-loads", now=datetime.now(UTC) + timedelta(days=400))["items"] == []
    assert read(tenant_b) == [] and tenant_b.get("/ai/memory").json()["items"] == []
    assert tenant_b.get("/ai/supply-chain").json()["items"] == []
    # Memory cannot change what an agent may do: the authorization code never reads it.
    src = inspect.getsource(D) + inspect.getsource(service.resolve) + inspect.getsource(service._resolve_grant)
    assert "memory" not in src.lower()
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM ai_decisions WHERE request_id = 'req-7' AND outcome = 'DENY'") == 1


COMP = {"external_id": "test-model", "comp_version": "2026-11", "kind": "model", "name": "Dispatch model (synthetic)", "supplier": "Fixture Supplier",
        "digest_sha256": H["a"], "license": "Fixture-1.0", "evaluated_at": (datetime.now(UTC) - timedelta(days=10)).isoformat(),
        "depends_on": ["tokenizer-x"], "used_by_agents": ["dispatch-assistant", "ghost-agent"]}


def test_a_component_approval_is_pinned_to_one_digest_and_statements_are_not_called_verified(tenant_a, tenant_b):
    setup(tenant_a)
    imp = lambda *cs, role="analyst": tenant_a.post("/ai/supply-chain/components", {"data_label": "synthetic", "components": list(cs)}, role=role)  # noqa: E731
    assert imp(COMP, {"external_id": "prompt-dispatch", "comp_version": "7", "kind": "prompt_template", "name": "Dispatch prompt (synthetic)"}).status_code == 201
    view = lambda: {(c["external_id"], c["comp_version"]): c for c in tenant_a.get("/ai/supply-chain", role="viewer").json()["items"]}  # noqa: E731
    m = view()[("test-model", "2026-11")]
    assert m["digest_basis"] == "declared" and m["training_provenance"] == "unknown" and m["approval_matches_digest"] is False
    assert m["flags"] == ["not_approved", "training_provenance_unknown"]
    assert m["affected_agents"] == ["dispatch-assistant"] and m["agents_not_in_inventory"] == ["ghost-agent"]
    assert set(view()[("prompt-dispatch", "7")]["flags"]) == {"not_approved", "no_digest_stated", "license_missing", "no_evaluation_on_record"}
    url = f"/ai/supply-chain/components/{m['id']}/approval"
    ok = {"decision": "approve", "digest_sha256": H["a"], "expected_version": m["version"]}
    assert tenant_a.post(url, {**ok, "digest_sha256": H["b"]}, role="tenant_admin").json()["error"]["code"] == "digest_mismatch"
    assert tenant_a.post(url, ok, role="tenant_admin").status_code == 200
    m = view()[("test-model", "2026-11")]
    assert m["approval_matches_digest"] is True and "not_approved" not in m["flags"]
    # The same version arrives with another digest: the approval no longer covers it, without anyone editing a status.
    assert imp({**COMP, "digest_sha256": H["f"]}).status_code == 201
    m = view()[("test-model", "2026-11")]
    assert m["approval_state"] == "approved" and m["approval_matches_digest"] is False and "digest_changed_since_approval" in m["flags"]
    bad = tenant_a.post(url, {"decision": "approve", "digest_sha256": H["a"], "expected_version": m["version"]}, role="approver")
    assert bad.status_code == 409 and bad.json()["error"]["code"] == "digest_mismatch"
    # A new version: changed dependencies and licence are shown; an old evaluation is stale.
    imp({**COMP, "comp_version": "2026-12", "digest_sha256": H["e"], "license": None, "depends_on": ["tokenizer-y"],
         "evaluated_at": (datetime.now(UTC) - timedelta(days=400)).isoformat()})
    out = tenant_a.get("/ai/supply-chain").json()
    ch = next(c for c in out["changes"] if c["external_id"] == "test-model")
    assert (ch["dependencies_added"], ch["dependencies_removed"], ch["license_changed"], ch["new_version_approved"]) == (["tokenizer-y"], ["tokenizer-x"], True, False)
    assert {"license_missing", "evaluation_stale", "not_approved"} <= set(view()[("test-model", "2026-12")]["flags"])
    assert "nothing here was verified" in out["note"]
    assert "open(" not in inspect.getsource(supply) and "import requests" not in inspect.getsource(supply)


def test_the_importer_cannot_approve_a_component(tenant_a):
    setup(tenant_a)
    tenant_a.post("/ai/supply-chain/components", {"data_label": "synthetic", "components": [COMP]}, role="tenant_admin")
    c = next(x for x in tenant_a.get("/ai/supply-chain").json()["items"] if x["external_id"] == "test-model")
    body = {"decision": "approve", "digest_sha256": H["a"], "expected_version": c["version"]}
    url = f"/ai/supply-chain/components/{c['id']}/approval"
    assert tenant_a.post(url, body, role="analyst").status_code == 403                                     # not a reviewer role
    r = tenant_a.post(url, body, role="tenant_admin")
    assert r.status_code == 403 and r.json()["error"]["code"] == "self_review"
    assert tenant_a.post(url, {**body, "expected_version": 99}, role="approver").status_code == 409
    assert tenant_a.post(url, body, role="approver").json()["approval_state"] == "approved"


def test_vendor_view_keeps_approved_observed_suspected_and_unreported_apart_and_rules_follow(tenant_a):
    setup(tenant_a)
    time.sleep(0.05)
    at = datetime.now(UTC)
    ev = lambda n, **kw: demo._event(n, "model.invoked", at, **kw)                                          # noqa: E731
    with tenant_a.conn() as c:
        provider = scalar(c, "SELECT model_provider FROM ai_agents WHERE external_id = 'dispatch-assistant'")
        service.import_events(c, tenant_a.id, None, [
            ev(300, provider_ref=provider), ev(301, provider_ref="other-provider"),
            {**ev(302, provider_ref="other-provider"), "agent_ref": "unlisted-workload"},
            demo._event(303, "document.retrieved", at, document_ref="customer-file"),                       # not allowed for this agent
            demo._event(304, "document.retrieved", at, document_ref="sop-loads"),                           # allowed
            demo._event(305, "document.retrieved", at, document_ref="never-registered")])
        res = {r["id"]: r for r in rules.evaluate(c, 1, now=at + timedelta(minutes=1))["rules"]}
    v = tenant_a.get("/ai/vendors", role="viewer").json()
    assert [a["external_id"] for a in v["approved_deployments"]] == ["dispatch-assistant"]
    assert [(o["agent_ref"], o["provider"]) for o in v["observed_matching"]] == [("dispatch-assistant", provider)]
    assert sorted((s["agent_ref"], s["match"]) for s in v["suspected"]) == [("dispatch-assistant", "provider_differs"), ("unlisted-workload", "workload_not_in_inventory")]
    assert v["missing_coverage"] == [] and "not a discovery of all AI use" in v["note"]
    assert v["totals"] == {"approved_deployments": 1, "observed_matching": 1, "suspected": 2, "missing_coverage": 0} and v["complete"] is True
    # A cut list says so and keeps its total; a read that stopped at its cap is not complete, whatever fits in the answer.
    cut = tenant_a.get("/ai/vendors", params={"limit": 1}).json()
    assert len(cut["suspected"]) == 1 and cut["totals"]["suspected"] == 2 and cut["complete"] is False and cut["shown_limit"] == 1
    assert tenant_a.get("/ai/vendors", params={"limit": 0}).status_code == 422
    with tenant_a.conn() as c, pytest.MonkeyPatch.context() as mp:
        mp.setattr(supply, "VENDOR_REPORTED", 1)
        capped = supply.vendors(c)
    assert capped["complete"] is None and capped["read_limits"]["reported_pairs_reached"] is True and capped["read_limits"]["agents_reached"] is False
    assert [f["dedup_key"] for f in res["AI-12"]["findings"]] == ["AI-12:dispatch-assistant:other-provider"]
    assert len(res["AI-12"]["insufficient"]) == 1 and res["AI-12"]["findings"][0]["confidence"] == "low"
    f8 = res["AI-08"]
    assert [f["dedup_key"] for f in f8["findings"]] == ["AI-08:dispatch-assistant:customer-file"] and "not proof of what was read" in f8["findings"][0]["text"]
    texts = " ".join(i["text"] for i in f8["insufficient"])
    assert "never-registered is not on record" in texts and "doc-rev-03" in texts                          # the seeded, unregistered document


def test_a_vector_index_a_pipeline_and_an_endpoint_are_declared_components_with_the_same_approval_rules(tenant_a):
    imp = lambda *cs: tenant_a.post("/ai/supply-chain/components", {"data_label": "synthetic", "components": list(cs)})  # noqa: E731
    base = {"comp_version": "3", "digest_sha256": "c" * 64, "license": "internal"}
    new = [{**base, "external_id": "idx-loads", "kind": "vector_index", "name": "Load notes index (synthetic)"},
           {**base, "external_id": "pipe-ingest", "kind": "pipeline", "name": "Ingest pipeline (synthetic)"},
           {**base, "external_id": "ep-dispatch", "kind": "inference_endpoint", "name": "Dispatch endpoint (synthetic)"}]
    assert imp(*new).status_code == 201
    assert imp({**base, "external_id": "gpu-1", "kind": "gpu", "name": "Not a kind"}).status_code == 422          # no free-form kind
    by = {c["external_id"]: c for c in tenant_a.get("/ai/supply-chain").json()["items"]}
    # What a vector index was built from is asked for like a dataset's provenance; an endpoint or a pipeline is not asked.
    assert "training_provenance_unknown" in by["idx-loads"]["flags"]
    assert "training_provenance_unknown" not in by["pipe-ingest"]["flags"] and "training_provenance_unknown" not in by["ep-dispatch"]["flags"]
    for c in by.values():
        assert c["digest_basis"] == "declared" and "not_approved" in c["flags"] and "no_evaluation_on_record" not in c["flags"]
    # The approval is pinned to the digest and is another person's, as for every component.
    url = f"/ai/supply-chain/components/{by['idx-loads']['id']}/approval"
    body = {"decision": "approve", "digest_sha256": "c" * 64, "expected_version": by["idx-loads"]["version"]}
    assert tenant_a.post(url, body).status_code in (403, 409)                                                  # the importer cannot
    assert tenant_a.post(url, body, role="approver").status_code == 200
    assert next(c for c in tenant_a.get("/ai/supply-chain").json()["items"] if c["external_id"] == "idx-loads")["approval_matches_digest"] is True
    assert imp({**new[0], "digest_sha256": "d" * 64}).status_code == 201                                       # the index was rebuilt
    again = next(c for c in tenant_a.get("/ai/supply-chain").json()["items"] if c["external_id"] == "idx-loads")
    assert again["approval_matches_digest"] is False and "digest_changed_since_approval" in again["flags"]
