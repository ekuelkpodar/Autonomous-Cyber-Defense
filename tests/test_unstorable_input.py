"""Valid JSON can carry what the database cannot hold or give back. Every import must refuse it as the caller's input
(a 4xx, a rejected record or a quarantined one) and never answer with a server error or store half a batch."""
import json
from datetime import UTC, datetime

import pytest

from packages.connectors import telemetry
from packages.core import storable
from packages.domain.contracts import AssetIn, EventIn

NUL, HALF = "a\u0000b", "a\ud800b"


def test_what_cannot_be_stored_is_named_and_a_kept_copy_is_made_storable():
    assert storable.problem({"a": ["fine", 1, 2.5, None, True, "ünïcode \U0001f600"]}) is None
    for bad in (NUL, HALF, {"k": [NUL]}, {NUL: 1}, [float("nan")], {"x": float("inf")}):
        assert storable.problem(bad), bad
    clean = storable.scrub({NUL: [HALF, float("nan"), {"deep": NUL}], "n": 3})
    assert storable.problem(clean) is None and clean["n"] == 3
    json.dumps(clean).encode("utf-8")                                       # encodes, which the original would not
    deep: list = []
    for _ in range(500):
        deep = [deep]
    assert storable.problem(deep) is None and storable.scrub(deep) is not None      # no recursion error either way


def test_a_contract_refuses_unstorable_text_numbers_and_times_far_out_of_range():
    ok = {"external_id": "a-1", "name": "A", "asset_type": "server"}
    AssetIn.model_validate(ok)
    for bad in ({**ok, "name": NUL}, {**ok, "tags": [HALF]}):
        with pytest.raises(ValueError):
            AssetIn.model_validate(bad)
    ev = {"schema_version": "1.0", "event_id": "e-1", "source": "s", "observed_at": "2026-11-10T09:00:00+00:00", "event_class": "other",
          "asset_external_id": "a-1", "severity": "low", "classification": "synthetic"}
    EventIn.model_validate(ev)
    for bad in ({**ev, "observed_at": "9999-12-31T23:59:59-12:00"}, {**ev, "observed_at": "0001-01-01T00:00:00+05:00"},
                {**ev, "attributes": {"x": float("nan")}}, {**ev, "attributes": {NUL: 1}}):
        with pytest.raises(ValueError):
            EventIn.model_validate(bad)


def test_a_sensor_file_with_hostile_lines_is_accounted_for_line_by_line():
    amap = {"10.20.0.11": "demo-web-01"}
    base = {"timestamp": "2026-11-10T09:00:01.000000+0000", "flow_id": 1, "event_type": "alert", "src_ip": "10.20.0.11", "src_port": 4,
            "dest_ip": "203.0.113.9", "dest_port": 443, "proto": "TCP",
            "alert": {"action": "allowed", "gid": 1, "signature_id": 9100001, "rev": 1, "signature": "SYNTHETIC s", "category": "c", "severity": 3}}
    lines = [json.dumps(base),
             json.dumps({**base, "flow_id": 2, "timestamp": "0001-01-01T00:00:00+05:00"}),          # overflows on conversion
             json.dumps({**base, "flow_id": 3, "src_port": {"nested": ["payload"]}}),                # an object where a number belongs
             json.dumps({**base, "flow_id": 4, "alert": {**base["alert"], "signature": "x\\u0000y"}}).replace("\\\\u0000", "\\u0000"),
             json.dumps({**base, "flow_id": 5}).replace('"TCP"', '"\\ud800"'),                         # half a surrogate pair
             "[" * 19_000,                                                                             # nested too deep to parse
             json.dumps({**base, "flow_id": 6, "dest_port": float("nan")})]
    out = telemetry.parse("suricata-eve", "\n".join(lines), amap, "synthetic")
    assert len(out.events) == 1 and out.events[0]["attributes"]["dest_port"] == 443
    assert len(out.rejected) == 6 and out.lines == 7 and [r["line"] for r in out.rejected] == [2, 3, 4, 5, 6, 7]
    assert storable.problem(out.events) is None and storable.problem(out.rejected) is None
    wazuh = json.dumps({"timestamp": "2026-11-10T09:00:01+00:00", "id": "1", "rule": {"id": "5", "level": 3, "groups": 5},
                        "agent": {"id": "001", "name": "x", "ip": "10.20.0.11"}})
    w = telemetry.parse("wazuh-alerts", wazuh, amap, "synthetic")
    assert len(w.rejected) == 1 and not w.events


@pytest.mark.security
def test_every_import_answers_hostile_documents_with_a_refusal_and_never_a_server_error(tenant_a):
    tenant_a.seed()
    client, h = tenant_a.client, tenant_a.h("analyst")
    admin = tenant_a.h("tenant_admin")

    def post(path, headers=h, **kw):
        r = client.post("/api/v1" + path, headers=headers, **kw)
        assert r.status_code < 500, (path, r.status_code, r.text[:200])
        return r

    nul_json = lambda d: json.dumps(d).encode()                              # noqa: E731
    asset = {"external_id": "hostile-1", "name": NUL, "asset_type": "server"}
    # Inventory: JSON with a NUL, nested too deep, CSV with an over-long field, an extra column, a non-ASCII digit.
    assert post("/imports/assets", content=nul_json({"assets": [asset]}), headers={**h, "content-type": "application/json"}).status_code == 422
    assert post("/imports/assets", content=b"[" * 200_000, headers={**h, "content-type": "application/json"}).status_code == 400
    csv_h = {**h, "content-type": "text/csv"}
    assert post("/imports/assets", content=("external_id,name\nx," + "y" * 140_000).encode(), headers=csv_h).status_code in (201, 400)
    extra = post("/imports/assets", content=b"external_id,name,asset_type\nextra-1,E,server,surplus\n", headers=csv_h)
    assert extra.status_code == 201 and extra.json()["quarantined"] == 1
    digit = post("/imports/assets", content="external_id,name,asset_type,criticality\nd-1,D,server,\u00b2\n".encode(), headers=csv_h)
    assert digit.status_code == 201 and digit.json()["quarantined"] == 1
    # SBOM: wrong types and a NUL made by percent-decoding a package URL.
    q = {"asset": "demo-web-01"}
    for doc in ({"bomFormat": "CycloneDX", "specVersion": "1.5", "metadata": 5, "components": []},
                {"spdxVersion": "SPDX-2.3", "SPDXID": [], "packages": [{"SPDXID": [], "name": "p"}]},
                {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [{"type": "library", "name": "p", "version": "1",
                                                                              "purl": "pkg:npm/a@1%00"}]},
                {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [{"type": "library", "name": NUL, "version": "1"}]}):
        r = post("/imports/sbom", content=nul_json(doc), params=q)
        assert r.status_code in (201, 422), r.text[:200]
    # Events: a time that cannot be converted, a NUL in a stored field, a number that is not one.
    ev = {"schema_version": "1.0", "event_id": "h-1", "source": "s", "observed_at": "2026-11-10T09:00:00+00:00", "event_class": "other",
          "asset_external_id": "demo-web-01", "severity": "low", "classification": "synthetic"}
    out = post("/imports/events", json={"events": [{**ev, "observed_at": "9999-12-31T23:59:59-12:00"}, {**ev, "event_id": "h-2", "outcome": NUL},
                                                   {**ev, "event_id": "h-3"}]})
    assert out.status_code in (201, 422)
    # AI records.
    ai = {"schema_version": "ai.event.v1", "event_id": "ai-h-1", "source_id": "hostile-src", "event_type": "run.started", "trace_id": "t",
          "occurred_at": "2026-11-10T09:00:00+00:00", "run_id": "r", "agent_ref": "a"}
    # A batch that holds a character no record could keep is refused whole, with nothing stored ...
    for bad in ({**ai, "model_version": NUL}, {**ai, NUL: 1}):
        assert post("/ai/events/batches", json={"events": [bad, {**ai, "event_id": "ai-h-4"}]}, headers=admin).status_code == 422
    with tenant_a.conn() as c:
        assert c.exec_driver_sql("SELECT count(*) FROM ai_events WHERE source_id = 'hostile-src'").scalar() == 0
    # ... and an event whose time cannot be converted is set aside while the rest of its batch is stored.
    batch = post("/ai/events/batches", json={"events": [{**ai, "event_id": "ai-h-3", "occurred_at": "9999-12-31T23:59:59-12:00"},
                                                         {**ai, "event_id": "ai-h-4"}]}, headers=admin)
    assert batch.status_code == 201 and batch.json()["accepted"] == 1 and batch.json()["quarantined"] == 1
    for path in ("/ai/supply-chain/ml-bom", "/ai/supply-chain/spdx-ai"):
        for doc in ({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"type": [], "name": "m"}]},
                    {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [{"type": [], "spdxId": "x"}]}):
            assert post(path, json={"data_label": "synthetic", "document": doc}, headers=admin).status_code == 422
    arn = "arn:aws:sagemaker:" + "r" * 150 + ":" + "1" * 250 + ":model/m"
    cloud = post("/ai/cloud/exports", json={"format": "aws-tagging", "exported_at": datetime.now(UTC).isoformat(), "data_label": "synthetic",
                                            "document": {"ResourceTagMappingList": [{"ResourceARN": arn}]}}, headers=admin)
    assert cloud.status_code in (201, 422)
    old = post("/ai/cloud/exports", json={"format": "aws-tagging", "exported_at": "0001-01-01T00:00:00+14:00", "data_label": "synthetic",
                                          "document": {"ResourceTagMappingList": []}}, headers=admin)
    assert old.status_code == 422
    # Nothing above left the tenant's lists unreadable.
    for path in ("/events", "/assets", "/ai/runs", "/ai/coverage", "/ai/cloud", "/ai/cloud/resources", "/quarantine"):
        assert client.get("/api/v1" + path, headers=admin).status_code == 200, path
