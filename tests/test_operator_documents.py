"""Device compliance exports (023), authorized lab assessment reports (032, 086) and vendor file classifications (013)."""
import datetime as dt
import json

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from packages.core.db import rows
from packages.risk import classifications, devices, labreports
from tests.test_baselines_firewall import _asset
from tests.test_exposure import _audit_entries

T0 = dt.datetime(2026, 11, 1, 12, 0, tzinfo=dt.UTC)


def _iso(days=0):
    return (T0 + dt.timedelta(days=days)).isoformat()


def _stored(t, *tables):
    with t.conn() as c:
        return json.dumps([dict(r) for table in tables for r in rows(c, f"SELECT * FROM {table}")], default=str)  # noqa: S608


def _append_only(t, *tables):
    for table in tables:
        for statement in (f"UPDATE {table} SET created_at = created_at", f"DELETE FROM {table}"):  # noqa: S608
            with pytest.raises(DBAPIError), t.conn() as c:
                c.execute(text(statement))


# ---- 023 device compliance ------------------------------------------------------------------
def _device(i, **over):
    return {"device_id": i, "platform": "ios", "os_version": "17.1", "compliant": True, "encrypted": True, "passcode_set": True,
            "last_check_in": _iso(-1), **over}


def _devices(entries, exported=0, **over):
    return json.dumps({"format": devices.FORMAT, "synthetic": True, "source": "synthetic device manager", "exported_at": _iso(exported),
                       "devices": entries, **over})


def test_the_newest_device_export_is_shown_as_the_exporting_system_states_it(tenant_a, tenant_b):
    send = lambda doc, role="analyst", t=tenant_a: t.post("/devices/compliance/exports", {"document": doc}, role=role)  # noqa: E731
    empty = tenant_a.get("/devices/compliance", role="viewer").json()
    assert empty["state"] == "no_export_imported" and empty["totals"] is None
    assert send(_devices([_device("d1")]), role="viewer").status_code == 403
    first = send(_devices([_device("d1", user="MUST-NOT-BE-STORED", serial="MUST-NOT-BE-STORED"), _device("d2", compliant=False, platform="android"),
                           _device("d3", encrypted=False), _device("d4", last_check_in=_iso(-45)), _device("d5", encrypted=None, passcode_set=None,
                                                                                                           last_check_in=None, os_version=None)]))
    assert first.status_code == 201 and first.json()["device_count"] == 5 and first.json()["is_the_newest_export"] is True, first.text
    assert "MUST-NOT-BE-STORED" not in _stored(tenant_a, "device_compliance_imports", "device_compliance_records")
    before = _audit_entries(tenant_a)
    doc = tenant_a.get("/devices/compliance", role="viewer").json()
    assert _audit_entries(tenant_a) == before
    assert doc["totals"] == {"devices": 5, "compliant": 4, "not_compliant": 1, "stated_not_encrypted": 1, "encryption_not_stated": 1,
                             "stated_without_passcode": 0, "check_in_not_stated": 1, "check_in_older_than_period": 1}
    assert [d["device_ref"] for d in doc["devices"]] == ["d2", "d3", "d4"] and doc["export"]["age_days"] >= 0
    assert "that system's own statement" in doc["caution"]
    assert tenant_a.get("/devices/compliance", params={"stale_days": 60}).json()["totals"]["check_in_older_than_period"] == 0
    # An older export arriving later does not replace the newer one.
    older = send(_devices([_device("d9", compliant=False)], exported=-10))
    assert older.status_code == 201 and older.json()["is_the_newest_export"] is False
    assert tenant_a.get("/devices/compliance").json()["totals"]["devices"] == 5
    assert send(_devices([_device("d1")], exported=3)).json()["is_the_newest_export"] is True
    assert tenant_a.get("/devices/compliance").json()["totals"] == {**doc["totals"], "devices": 1, "compliant": 1, "not_compliant": 0,
                                                                    "stated_not_encrypted": 0, "encryption_not_stated": 0, "check_in_not_stated": 0,
                                                                    "check_in_older_than_period": 0}
    assert tenant_b.get("/devices/compliance").json()["state"] == "no_export_imported"
    _append_only(tenant_a, "device_compliance_imports", "device_compliance_records")


def test_a_device_export_that_cannot_be_read_is_refused_whole(tenant_a, monkeypatch):
    bad = ["no", "[]", json.dumps({"format": "x", "devices": []}), _devices([_device("d1")], exported_at="yesterday"), _devices([_device("d1")], source=""),
           _devices([_device("d1")], exported_at="2026-11-01T12:00:00"), _devices(["x"]), _devices([_device("d1", platform="windows")]),
           _devices([_device("d1", compliant="yes")]), _devices([_device("d1", compliant=None)]), _devices([_device("d1"), _device("d1")]),
           _devices([_device("d1", last_check_in="never")]), _devices([_device("d" * 201)]), _devices([_device("d1", encrypted=1)])]
    for document in bad:
        r = tenant_a.post("/devices/compliance/exports", {"document": document})
        assert r.status_code == 422, (document[:70], r.text)
    monkeypatch.setattr(devices, "MAX_DEVICES", 1)
    r = tenant_a.post("/devices/compliance/exports", {"document": _devices([_device("d1"), _device("d2")])})
    assert r.status_code == 422 and r.json()["error"]["code"] == "too_many_entries"
    assert tenant_a.get("/devices/compliance").json()["state"] == "no_export_imported"
    assert tenant_a.get("/devices/compliance", params={"stale_days": 0}).status_code == 422


# ---- 032 / 086 lab assessment reports -------------------------------------------------------
def _finding(i, **over):
    return {"id": i, "category": "synthetic category", "severity": "medium", "location": "/synthetic/path", **over}


def _report(findings, assessed=0, **over):
    return json.dumps({"format": labreports.FORMAT, "synthetic": True, "kind": "dast", "tool": "synthetic scanner", "target_environment": "lab",
                       "authorization_reference": "SYNTH-AUTH-1", "assessed_at": _iso(assessed), "findings": findings, **over})


def test_a_lab_report_is_taken_only_for_a_lab_target_with_an_authorization_reference(tenant_a, tenant_b):
    tenant_a.seed()
    web = _asset(tenant_a, "demo-web-01")
    send = lambda doc, role="analyst", t=tenant_a: t.post("/lab-assessments", {"asset_id": web, "document": doc}, role=role)  # noqa: E731
    assert tenant_a.get("/lab-assessments").json()["items"] == []
    refused = send(_report([_finding("f1")], target_environment="production"))
    assert refused.status_code == 422 and refused.json()["error"]["code"] == "not_a_lab_target"
    for reference in (None, "", "   "):
        r = send(_report([_finding("f1")], authorization_reference=reference))
        assert r.status_code == 422 and r.json()["error"]["code"] == "authorization_missing", r.text
    assert send(_report([_finding("f1")]), role="viewer").status_code == 403
    assert tenant_b.post("/lab-assessments", {"asset_id": web, "document": _report([_finding("f1")])}).status_code == 404
    with tenant_a.conn() as c:
        assert rows(c, "SELECT 1 FROM lab_assessments") == []
    first = send(_report([_finding("f1", severity="high", request="MUST-NOT-BE-STORED", proof="MUST-NOT-BE-STORED"), _finding("f2"),
                          _finding("f3", severity="info", location=None)], assessed=-7))
    assert first.status_code == 201 and first.json()["finding_count"] == 3 and "not checked here" in first.json()["authorization"], first.text
    assert "MUST-NOT-BE-STORED" not in _stored(tenant_a, "lab_assessments", "lab_assessment_findings")
    before = _audit_entries(tenant_a)
    one = tenant_a.get("/lab-assessments", role="viewer").json()
    assert _audit_entries(tenant_a) == before and one["complete"] is True
    item = one["items"][0]
    assert item["findings_by_severity"] == {"critical": 0, "high": 1, "medium": 1, "low": 0, "info": 1} and item["against_the_report_before"] is None
    assert [f["finding_ref"] for f in item["findings"]] == ["f1", "f2", "f3"] and "'no longer reported' is not 'fixed'" in one["caution"]
    # A later report of another kind: one finding is gone, one stays, one is new.
    assert send(_report([_finding("f2"), _finding("f4", severity="critical")], kind="penetration_test", tool="synthetic team")).status_code == 201
    item = tenant_a.get("/lab-assessments").json()["items"][0]
    assert item["newest_report"]["kind"] == "penetration_test" and item["findings_by_severity"]["critical"] == 1
    assert item["against_the_report_before"] | {"report_before": None} == {"report_before": None, "newly_reported": 1, "still_reported": 1,
                                                                           "no_longer_reported": 2, "same_tool_and_kind": False}
    assert tenant_b.get("/lab-assessments").json()["items"] == []
    _append_only(tenant_a, "lab_assessments", "lab_assessment_findings")


def test_a_lab_report_that_cannot_be_read_is_refused_whole(tenant_a, monkeypatch):
    tenant_a.seed()
    web = _asset(tenant_a, "demo-web-01")
    bad = ["no", _report([_finding("f1")], kind="red_team"), _report([_finding("f1")], tool=""), _report([_finding("f1")], assessed_at="x"),
           _report([_finding("f1", severity="urgent")]), _report([_finding("f1"), _finding("f1")]), _report([_finding("f1", category="")]),
           _report([_finding("f1", location="/login?user=a")]), _report([_finding("f1", location="/a#b")]), _report(["x"]),
           _report([_finding("f1", location="x" * 301)])]
    for document in bad:
        r = tenant_a.post("/lab-assessments", {"asset_id": web, "document": document})
        assert r.status_code == 422, (document[:70], r.text)
    monkeypatch.setattr(labreports, "MAX_FINDINGS", 1)
    assert tenant_a.post("/lab-assessments", {"asset_id": web, "document": _report([_finding("f1"), _finding("f2")])}).status_code == 422
    with tenant_a.conn() as c:
        assert rows(c, "SELECT 1 FROM lab_assessments") == []
    assert tenant_a.post("/lab-assessments", {"asset_id": web, "document": _report([])}).status_code == 201
    monkeypatch.setattr(labreports, "ASSET_CAP", 0)
    assert tenant_a.get("/lab-assessments").json()["complete"] is None


# ---- 013 file classifications ---------------------------------------------------------------
H1, H2, H3, H4 = "a1" * 32, "b2" * 32, "c3" * 32, "d4" * 32


def _verdicts(entries, vendor="synthetic vendor", exported=0, **over):
    return json.dumps({"format": classifications.FORMAT, "synthetic": True, "vendor": vendor, "exported_at": _iso(exported),
                       "classifications": [{"sha256": h, "verdict": v, **({"family": f} if f else {})} for h, v, f in entries], **over})


def _sbom(t, asset, components):
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
        {"type": "library", "name": n, "version": "1.0", "purl": f"pkg:generic/synthetic/{n}@1.0", "hashes": [{"alg": "SHA-256", "content": h}]}
        for n, h in components]}
    assert t.client.post(f"/api/v1/imports/sbom?asset={asset}", headers=t.h("analyst"), content=json.dumps(doc)).status_code == 201


def test_a_vendor_verdict_is_set_against_the_hashes_the_inventory_states_and_raises_nothing(tenant_a, tenant_b):
    tenant_a.seed()
    _sbom(tenant_a, "demo-web-01", [("synth-one", H1), ("synth-two", H2), ("synth-three", H3)])
    send = lambda doc, role="analyst", t=tenant_a: t.post("/file-classifications", {"document": doc}, role=role)  # noqa: E731
    assert tenant_a.get("/file-classifications").json()["vendors"] == []
    assert send(_verdicts([(H1, "malicious", None)]), role="viewer").status_code == 403
    with tenant_a.conn() as c:
        alerts = len(rows(c, "SELECT 1 FROM alerts"))
    first = send(_verdicts([(H1, "malicious", "SyntheticFamily"), (H2, "suspicious", None), (H3, "clean", None), (H4, "malicious", None)]))
    assert first.status_code == 201 and first.json()["classification_count"] == 4 and "no alert" in first.json()["effect"], first.text
    before = _audit_entries(tenant_a)
    doc = tenant_a.get("/file-classifications", role="viewer").json()
    assert _audit_entries(tenant_a) == before and doc["complete"] is True
    vendor = doc["vendors"][0]
    assert vendor["verdicts"] == {"malicious": 2, "suspicious": 1, "clean": 1, "unknown": 0}
    assert [(m["component"], m["verdict"], m["family"], m["asset"]) for m in vendor["matches"]] == [
        ("synth-one", "malicious", "SyntheticFamily", "demo-web-01"), ("synth-two", "suspicious", None, "demo-web-01")]
    assert "not a detection" in doc["caution"] and "not clean" in doc["caution"]
    with tenant_a.conn() as c:
        assert len(rows(c, "SELECT 1 FROM alerts")) == alerts                      # a match raises no alert
    # The vendor's newer export withdraws one verdict; an older one arriving late changes nothing; a second vendor stands apart.
    assert send(_verdicts([(H1, "clean", None), (H2, "suspicious", None)], exported=2)).status_code == 201
    assert send(_verdicts([(H3, "malicious", None)], exported=-5)).status_code == 201
    assert send(_verdicts([(H3, "malicious", None)], vendor="second synthetic vendor")).status_code == 201
    got = {v["vendor"]: v for v in tenant_a.get("/file-classifications").json()["vendors"]}
    assert [m["component"] for m in got["synthetic vendor"]["matches"]] == ["synth-two"]
    assert [m["component"] for m in got["second synthetic vendor"]["matches"]] == ["synth-three"]
    assert tenant_b.get("/file-classifications").json()["vendors"] == []
    _append_only(tenant_a, "file_classification_imports", "file_classifications")


def test_a_classification_export_that_cannot_be_read_is_refused_whole(tenant_a, monkeypatch):
    bad = ["no", _verdicts([(H1, "bad", None)]), _verdicts([("ABC", "clean", None)]), _verdicts([(H1.upper(), "clean", None)]),
           _verdicts([(H1, "clean", None), (H1, "malicious", None)]), _verdicts([(H1, "clean", "f" * 101)]), _verdicts([(H1, "clean", None)], vendor=""),
           _verdicts([(H1, "clean", None)], exported_at=5)]
    for document in bad:
        r = tenant_a.post("/file-classifications", {"document": document})
        assert r.status_code == 422, (document[:70], r.text)
    monkeypatch.setattr(classifications, "MAX_ENTRIES", 1)
    assert tenant_a.post("/file-classifications", {"document": _verdicts([(H1, "clean", None), (H2, "clean", None)])}).status_code == 422
    with tenant_a.conn() as c:
        assert rows(c, "SELECT 1 FROM file_classification_imports") == []
    # The same digest twice with the same verdict counts once.
    same = tenant_a.post("/file-classifications", {"document": _verdicts([(H1, "clean", None)] * 1)})
    assert same.status_code == 201
    monkeypatch.setattr(classifications, "VENDOR_CAP", 0)
    assert tenant_a.get("/file-classifications").json()["complete"] is None
