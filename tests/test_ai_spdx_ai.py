"""SPDX 3 AI profile reading: the AI and dataset packages of an operator-supplied JSON-LD document, metadata only."""
import copy
import json
from pathlib import Path

import pytest

from packages.aigov import spdx_ai
from packages.connectors.sbom import SbomError
from packages.core.db import scalar

DOC = json.loads((Path(__file__).parent.parent / "fixtures/synthetic/demo_ai_bom.spdx3.json").read_text())
P = "urn:fixture:spdx3"


def _el(doc, spdx_id):
    return next(e for e in doc["@graph"] if e.get("spdxId") == spdx_id)


def test_every_element_is_read_rejected_with_a_reason_or_counted_as_not_ai():
    r = spdx_ai.read(DOC)
    assert [(c["external_id"], c["kind"], c["comp_version"]) for c in r["components"]] == [
        (f"{P}:model-route-planner", "model", "3.1"), (f"{P}:data-routes-2026", "dataset", "2026.11")]
    assert len(r["components"]) + len(r["rejected"]) + r["ignored_not_ai"] == len(DOC["@graph"])
    assert r["rejected"] == [{"component": f"{P}:model-embedder",
                              "reason": "package has no software_packageVersion; an approval is pinned to a version, so one is needed"}]
    model, data = r["components"]
    # The supplier is read whether it is a reference to a listed agent or written in place.
    assert model["supplier"] == "Fixture Models Ltd (synthetic)" and data["supplier"] == "Fixture Freight Data (synthetic)"
    assert model["license"] == "Apache-2.0" and data["license"] is None
    # A package a relationship points to is linked only when the document lists it; the other is reported.
    assert model["depends_on"] == [f"{P}:data-routes-2026"]
    assert r["links_not_resolved"] == [{"component": f"{P}:model-route-planner", "relationship": "trainedOn", "ref": f"{P}:data-not-listed"}]
    # Statements, not checks: nothing is verified and the document was not validated.
    assert r["digest_basis"] == "declared" and r["validated"] is None and "not a pass" in r["note"]
    # No free text and no assessment from the AI profile is kept, and nothing is guessed.
    dumped = json.dumps(r["components"])
    assert "must not keep" not in dumped and '"low"' not in dumped
    assert model["training_provenance"] is None and model["evaluated_at"] is None
    assert {"ai_safetyRiskAssessment", "ai_limitation", "ai_informationAboutTraining"} <= set(r["fields_not_read"])
    assert set(model) == {"external_id", "comp_version", "kind", "name", "supplier", "digest_sha256", "license", "training_provenance",
                          "evaluated_at", "depends_on", "used_by_agents", "sbom_bom_ref"}


def test_malformed_packages_are_rejected_one_by_one_and_a_wrong_document_as_a_whole():
    doc = copy.deepcopy(DOC)
    model, data = _el(doc, f"{P}:model-route-planner"), _el(doc, f"{P}:data-routes-2026")
    model["verifiedUsing"].append({"type": "Hash", "algorithm": "sha256", "hashValue": "b" * 64})
    doc["@graph"].append(copy.deepcopy(data))
    doc["@graph"].append({"type": "ai_AIPackage", "spdxId": "urn:has spaces", "name": "also spaces", "software_packageVersion": "1"})
    doc["@graph"].append("not an element")
    r = spdx_ai.read(doc)
    reasons = {x["reason"] for x in r["rejected"]}
    assert "two different sha256 values for one package" in reasons
    assert "listed twice with the same identifier and version" in reasons
    assert any(x.startswith("neither spdxId nor name") for x in reasons)
    assert [c["external_id"] for c in r["components"]] == [f"{P}:data-routes-2026"]
    assert len(r["components"]) + len(r["rejected"]) + r["ignored_not_ai"] == len(doc["@graph"])
    # The context is compared as text: another version, a list of contexts or a renamed context is not read, and nothing is fetched.
    for bad in ({"@context": "https://spdx.org/rdf/3.0.0/spdx-context.jsonld", "@graph": []}, {"@context": [spdx_ai.CONTEXT], "@graph": []},
                {"@context": spdx_ai.CONTEXT}, {"@context": spdx_ai.CONTEXT, "@graph": {}}, {"spdxVersion": "SPDX-2.3"}, []):
        with pytest.raises(SbomError):
            spdx_ai.read(bad)


def test_missing_profile_fields_and_two_declared_licences_are_reported_and_nothing_is_chosen():
    doc = copy.deepcopy(DOC)
    model = _el(doc, f"{P}:model-route-planner")
    del model["releaseTime"], model["suppliedBy"]
    doc["@graph"].append({"type": "simplelicensing_LicenseExpression", "spdxId": f"{P}:licence-mit", "simplelicensing_licenseExpression": "MIT"})
    doc["@graph"].append({"type": "Relationship", "spdxId": f"{P}:rel-licence-2", "from": f"{P}:model-route-planner",
                          "relationshipType": "hasDeclaredLicense", "to": [f"{P}:licence-mit"]})
    # A concluded licence is someone's conclusion, not the supplier's declaration: it is not read.
    doc["@graph"].append({"type": "Relationship", "spdxId": f"{P}:rel-licence-3", "from": f"{P}:data-routes-2026",
                          "relationshipType": "hasConcludedLicense", "to": [f"{P}:licence-mit"]})
    r = spdx_ai.read(doc)
    model_out, data_out = r["components"]
    assert r["profile_fields_missing"] == [{"component": f"{P}:model-route-planner", "fields": ["releaseTime", "suppliedBy"]}]
    assert model_out["supplier"] is None
    assert r["more_than_one_declared_licence"] == [f"{P}:model-route-planner"] and model_out["license"] is None
    assert data_out["license"] is None


def test_an_spdx_ai_document_is_recorded_as_pending_components_with_declared_digests(tenant_a, tenant_b):
    tenant_a.seed()
    tenant_b.seed()
    body = {"data_label": "synthetic", "document": DOC}
    assert tenant_a.post("/ai/supply-chain/spdx-ai", body, role="viewer").status_code == 403
    r = tenant_a.post("/ai/supply-chain/spdx-ai", body, role="analyst")
    assert r.status_code == 201, r.text
    out = r.json()
    assert out["recorded"]["components"] == 2 and len(out["rejected"]) == 1 and out["validated"] is None
    mine = {c["external_id"]: c for c in tenant_a.get("/ai/supply-chain").json()["items"]}
    planner = mine[f"{P}:model-route-planner"]
    assert planner["approval_state"] == "pending" and planner["digest_basis"] == "declared" and planner["data_label"] == "synthetic"
    assert planner["depends_on"] == [f"{P}:data-routes-2026"]
    assert not any(c["external_id"].startswith(P) for c in tenant_b.get("/ai/supply-chain").json()["items"])
    only_other = {"data_label": "synthetic", "document": {**DOC, "@graph": [e for e in DOC["@graph"] if e["type"] == "software_Package"]}}
    empty = tenant_a.post("/ai/supply-chain/spdx-ai", only_other, role="analyst")
    assert empty.status_code == 422 and empty.json()["error"]["code"] == "nothing_usable"
    wrong = tenant_a.post("/ai/supply-chain/spdx-ai", {"data_label": "synthetic", "document": {"bomFormat": "CycloneDX"}}, role="analyst")
    assert wrong.status_code == 422 and wrong.json()["error"]["code"] == "not_an_spdx_ai_document"
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM ai_components WHERE external_id LIKE 'urn:fixture:spdx3:%'") == 2
