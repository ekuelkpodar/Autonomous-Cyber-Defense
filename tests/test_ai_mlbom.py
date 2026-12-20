"""ML-BOM reading: the machine-learning entries of an operator-supplied CycloneDX document, metadata only."""
import copy
import json
from pathlib import Path

import pytest

from packages.aigov import mlbom
from packages.connectors.sbom import SbomError
from packages.core.db import scalar

DOC = json.loads((Path(__file__).parent.parent / "fixtures/synthetic/demo_ml_bom.cdx.json").read_text())


def test_every_component_is_read_rejected_with_a_reason_or_ignored():
    r = mlbom.read(DOC)
    assert [(c["external_id"], c["kind"], c["comp_version"]) for c in r["components"]] == [
        ("model:fixture-route-planner", "model", "3.1"), ("data:fixture-routes-2026", "dataset", "2026.11")]
    assert len(r["components"]) + len(r["rejected"]) + r["ignored_not_ml"] == len(DOC["components"])
    assert r["rejected"] == [{"component": "model:fixture-embedder",
                              "reason": "component has no version; an approval is pinned to a version, so one is needed"}]
    model = r["components"][0]
    # A dataset the card refers to is linked only when the document lists it; the other reference is reported.
    assert model["depends_on"] == ["data:fixture-routes-2026"]
    assert r["dataset_refs_not_resolved"] == [{"component": "model:fixture-route-planner", "ref": "data:not-listed"}]
    assert r["digest_basis"] == "declared" and "no hash is verified" in r["note"]
    # Nothing from the model card's free text is kept, and nothing is guessed.
    assert "must not keep" not in json.dumps(r) and model["training_provenance"] is None and model["evaluated_at"] is None
    assert "modelCard.considerations" in r["fields_not_read"]


def test_malformed_entries_are_rejected_one_by_one_and_a_wrong_document_as_a_whole():
    doc = copy.deepcopy(DOC)
    doc["components"][0]["hashes"].append({"alg": "SHA-256", "content": "b" * 64})
    doc["components"][1]["bom-ref"] = "has spaces"
    doc["components"][1]["name"] = "also spaces"
    doc["components"].append(copy.deepcopy(DOC["components"][1]))
    doc["components"].append(copy.deepcopy(DOC["components"][1]))
    r = mlbom.read(doc)
    reasons = {x["reason"] for x in r["rejected"]}
    assert "two different SHA-256 values for one component" in reasons
    assert any(x.startswith("neither bom-ref nor name") for x in reasons)
    assert "listed twice with the same identifier and version" in reasons
    assert [c["external_id"] for c in r["components"]] == ["data:fixture-routes-2026"]
    for bad in ({"bomFormat": "SPDX"}, {"bomFormat": "CycloneDX", "specVersion": "0.9"}, [],
                {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": {}}):
        with pytest.raises(SbomError):
            mlbom.read(bad)


def test_an_ml_bom_is_recorded_as_pending_components_with_declared_digests(tenant_a, tenant_b):
    tenant_a.seed()
    tenant_b.seed()
    body = {"data_label": "synthetic", "document": DOC}
    assert tenant_a.post("/ai/supply-chain/ml-bom", body, role="viewer").status_code == 403
    r = tenant_a.post("/ai/supply-chain/ml-bom", body, role="analyst")
    assert r.status_code == 201, r.text
    out = r.json()
    assert out["recorded"]["components"] == 2 and len(out["rejected"]) == 1 and out["ignored_not_ml"] == 1
    view = tenant_a.get("/ai/supply-chain").json()
    mine = {c["external_id"]: c for c in view["items"]}
    planner = mine["model:fixture-route-planner"]
    assert planner["approval_state"] == "pending" and planner["digest_basis"] == "declared" and planner["data_label"] == "synthetic"
    assert planner["depends_on"] == ["data:fixture-routes-2026"]
    assert not any(c["external_id"].startswith(("model:fixture", "data:fixture")) for c in tenant_b.get("/ai/supply-chain").json()["items"])
    # A document with nothing usable records nothing and says so.
    empty = tenant_a.post("/ai/supply-chain/ml-bom", {"data_label": "synthetic", "document": {**DOC, "components": DOC["components"][2:]}},
                          role="analyst")
    assert empty.status_code == 422 and empty.json()["error"]["code"] == "nothing_usable"
    assert tenant_a.post("/ai/supply-chain/ml-bom", {"data_label": "synthetic", "document": {"bomFormat": "x"}}, role="analyst").status_code == 422
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM ai_components WHERE external_id LIKE '%fixture%'") == 2
