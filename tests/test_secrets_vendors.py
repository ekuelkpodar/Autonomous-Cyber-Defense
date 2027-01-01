"""Secret metadata with rotation status (049) and vendor assessments with sources and a review (068)."""
import datetime as dt
import json

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from packages.core.db import rows
from packages.risk import secrets_meta, vendors
from tests.test_custody_continuity import TODAY, _held
from tests.test_exposure import _audit_entries

NOW = dt.datetime.now(dt.UTC)


def _put(t, role="analyst", **body):
    return t.client.put("/api/v1/secrets/records", headers=t.h(role), json={"kind": "api_key", **body})


def test_secret_metadata_is_listed_with_rotation_and_expiry_derived_from_the_stated_dates(tenant_a, tenant_b):
    tenant_a.seed()
    ago = lambda days: (NOW - dt.timedelta(days=days)).isoformat()  # noqa: E731
    assert _put(tenant_a, role="viewer", external_id="x").status_code == 403
    made = _put(tenant_a, external_id="prod/portal/payment-api-key", owner="payments-team", store_label="vault (synthetic)", identity="id-svc-portal",
                rotation_days=90, last_rotated_at=ago(10), expires_at=(NOW + dt.timedelta(days=400)).isoformat())
    assert made.status_code == 201, made.text
    assert _put(tenant_a, external_id="late", rotation_days=30, last_rotated_at=ago(45), expires_at=(NOW + dt.timedelta(days=5)).isoformat()).status_code == 201
    assert _put(tenant_a, external_id="never", rotation_days=30).status_code == 201
    assert _put(tenant_a, external_id="plain", kind="certificate", expires_at=ago(1)).status_code == 201
    assert _put(tenant_a, external_id="old", rotation_days=1, last_rotated_at=ago(900), status="retired").status_code == 201
    before = _audit_entries(tenant_a)
    doc = tenant_a.get("/secrets/records", role="viewer").json()
    got = {i["external_id"]: i for i in doc["items"]}
    assert got["prod/portal/payment-api-key"]["rotation"]["state"] == "within_period" and got["prod/portal/payment-api-key"]["expiry"]["state"] == "later"
    assert got["prod/portal/payment-api-key"]["identity"] == "id-svc-portal"
    assert got["late"]["rotation"]["state"] == "overdue" and got["late"]["rotation"]["days_overdue"] == 15 and got["late"]["expiry"]["state"] == "expires_soon"
    assert got["never"]["rotation"] == {"state": "no_rotation_stated", "period_days": 30} and got["never"]["expiry"] == {"state": "no_expiry_stated"}
    assert got["plain"]["rotation"] == {"state": "no_period_stated"} and got["plain"]["expiry"]["state"] == "expired"
    assert got["old"]["rotation"] == {"state": "retired"} and got["old"]["expiry"] == {"state": "retired"}
    # Retired records are left out of every count; what is not stated is counted as such, never as fine.
    assert doc["totals"] == {"records": 5, "active": 4, "no_owner_stated": 3,
                             "rotation": {"within_period": 1, "overdue": 1, "no_period_stated": 1, "no_rotation_stated": 1},
                             "expiry": {"expired": 1, "expires_soon": 1, "later": 1, "no_expiry_stated": 1}}
    assert "no secret value is held" in doc["caution"] and _audit_entries(tenant_a) == before
    assert tenant_a.get("/secrets/records", params={"soon_days": 3}).json()["totals"]["expiry"]["expires_soon"] == 0
    # The same name again replaces the metadata of the same record.
    again = _put(tenant_a, external_id="late", rotation_days=30, last_rotated_at=ago(1))
    assert again.status_code == 200 and again.json()["version"] == 2
    assert {i["external_id"]: i for i in tenant_a.get("/secrets/records").json()["items"]}["late"]["rotation"]["state"] == "within_period"
    assert tenant_b.get("/secrets/records").json()["items"] == []
    with tenant_b.conn() as c:
        assert rows(c, "SELECT 1 FROM secret_records") == []


def test_a_secret_record_has_no_place_for_a_value(tenant_a, tenant_b, monkeypatch):
    tenant_b.seed(events=False)
    for extra in ({"value": "x"}, {"secret": "x"}, {"password": "x"}):
        assert _put(tenant_a, external_id="a", **extra).status_code == 422
    looks = ("AKIAIOSFODNN7EXAMPLEAKIAIOSFODNN7EXAMPLE", "-----BEGIN PRIVATE KEY-----", "eyJhbGciOiJIUzI1NiJ9.payload", "a" * 64)
    for field in ("external_id", "owner", "store_label"):
        for v in looks:
            r = _put(tenant_a, **{"external_id": "named", field: v})
            assert r.status_code == 422 and r.json()["error"]["code"] == "looks_like_a_secret", (field, v, r.text)
    assert not secrets_meta.looks_like_a_value("prod/payments/stripe-api-key-eu-west-1-primary-rotation-2026")
    with tenant_a.conn() as c:
        assert rows(c, "SELECT 1 FROM secret_records") == []
        columns = {r["column_name"] for r in rows(c, "SELECT column_name FROM information_schema.columns WHERE table_name = 'secret_records'")}
    assert not columns & {"value", "secret", "password", "token", "key", "material"}
    # An identity is named by its inventory name: unknown here, or another tenant's, is not found.
    assert _put(tenant_a, external_id="a", identity="id-svc-portal").status_code == 404
    assert _put(tenant_a, external_id="a", last_rotated_at=(NOW + dt.timedelta(days=1)).isoformat()).status_code == 422
    assert _put(tenant_a, external_id="a", rotation_days=0).status_code == 422
    assert _put(tenant_a, external_id="a", last_rotated_at="2026-01-01T00:00:00").status_code == 422
    assert _put(tenant_a, external_id="a").status_code == 201
    monkeypatch.setattr(secrets_meta, "ROW_CAP", 0)
    capped = tenant_a.get("/secrets/records").json()
    assert capped["complete"] is None and capped["items"] == []


def _vendor(t, ext="v1", role="analyst", **more):
    return t.client.put("/api/v1/vendors", headers=t.h(role), json={"external_id": ext, "name": f"Vendor {ext} (synthetic)", **more})


def _state(t, ext="v1"):
    return {v["vendor"]["external_id"]: v for v in t.get("/vendors").json()["vendors"]}[ext]["state"]


def test_a_vendor_assessment_names_its_sources_and_counts_only_after_another_person_reviews_it(tenant_a, tenant_b):
    assert _vendor(tenant_a, role="viewer").status_code == 403
    made = _vendor(tenant_a, provides="synthetic hosting", criticality=4)
    assert made.status_code == 201 and _vendor(tenant_a, provides="synthetic hosting and support").json()["version"] == 2
    vid = made.json()["id"]
    assert _state(tenant_a) == "not_assessed"
    ev = _held(tenant_a, "synthetic questionnaire answers")
    body = {"conclusion": "acceptable_with_conditions", "summary": "synthetic: acceptable if the restore test is repeated",
            "valid_until": str(TODAY + dt.timedelta(days=200)), "evidence_ids": [ev["id"]]}
    # No source, another tenant's source, a past date: refused, and nothing is stored.
    assert tenant_a.post(f"/vendors/{vid}/assessments", {**body, "evidence_ids": []}).status_code == 422
    assert tenant_a.post(f"/vendors/{vid}/assessments", {**body, "evidence_ids": [_held(tenant_b)["id"]]}).status_code == 404
    assert tenant_a.post(f"/vendors/{vid}/assessments", {**body, "valid_until": str(TODAY - dt.timedelta(days=1))}).status_code == 422
    assert tenant_a.post(f"/vendors/{vid}/assessments", body, role="approver").status_code == 403
    assert tenant_b.post(f"/vendors/{vid}/assessments", body).status_code == 404
    with tenant_a.conn() as c:
        assert rows(c, "SELECT 1 FROM vendor_assessments") == []
    a = tenant_a.post(f"/vendors/{vid}/assessments", body)
    assert a.status_code == 201, a.text
    a = a.json()
    assert a["state"] == "awaiting_review" and a["review"] is None and a["sources"][0]["sha256"] == ev["sha256"]
    assert _state(tenant_a) == "awaiting_review"
    # The author cannot review it, even with a role that may; a viewer cannot; another person can, once.
    path = f"/vendor-assessments/{a['id']}/review"
    assert tenant_a.post(path, {"decision": "accepted"}, role="analyst").status_code == 403
    own = tenant_a.post(f"/vendors/{vid}/assessments", body, role="tenant_admin").json()
    mine = tenant_a.post(f"/vendor-assessments/{own['id']}/review", {"decision": "accepted"}, role="tenant_admin")
    assert mine.status_code == 403 and mine.json()["error"]["code"] == "self_review", mine.text
    assert tenant_b.post(path, {"decision": "accepted"}, role="approver").status_code == 404
    assert _state(tenant_a) == "awaiting_review"
    ok = tenant_a.post(path, {"decision": "accepted", "comment": "synthetic review"}, role="approver")
    assert ok.status_code == 200 and ok.json()["review_decision"] == "accepted", ok.text
    assert tenant_a.post(path, {"decision": "rejected"}, role="approver").status_code == 409
    # The administrator's unreviewed assessment is the newest, so the vendor still awaits review; once it is accepted by
    # another person the vendor is accepted.
    assert _state(tenant_a) == "awaiting_review"
    assert tenant_a.post(f"/vendor-assessments/{own['id']}/review", {"decision": "accepted"}, role="approver").status_code == 200
    doc = tenant_a.get("/vendors", role="viewer").json()
    assert doc["vendors"][0]["state"] == "accepted" and doc["totals"]["accepted"] == 1 and "not a" in doc["caution"]
    assert doc["vendors"][0]["latest_assessment"]["review"]["by"] != doc["vendors"][0]["latest_assessment"]["assessed_by"]
    # A newer assessment replaces the state at once: until it is reviewed the vendor is awaiting review again.
    b = tenant_a.post(f"/vendors/{vid}/assessments", {**body, "conclusion": "not_acceptable"}).json()
    assert _state(tenant_a) == "awaiting_review"
    assert tenant_a.post(f"/vendor-assessments/{b['id']}/review", {"decision": "rejected"}, role="approver").status_code == 200
    assert _state(tenant_a) == "review_rejected"
    history = tenant_a.get(f"/vendors/{vid}").json()
    assert [x["state"] for x in history["assessments"]] == ["review_rejected", "accepted", "accepted"]
    assert tenant_b.get(f"/vendors/{vid}").status_code == 404 and tenant_b.get("/vendors").json()["vendors"] == []
    # A source is part of the record: it cannot be changed or removed afterwards.
    for statement in ("UPDATE vendor_assessment_sources SET evidence_id = evidence_id", "DELETE FROM vendor_assessment_sources"):
        with pytest.raises(DBAPIError), tenant_a.conn() as c:
            c.execute(text(statement))
    assert "summary" in json.dumps(history)


def test_an_expired_assessment_or_source_is_not_a_pass(tenant_a, monkeypatch):
    vid = _vendor(tenant_a).json()["id"]
    soon = (NOW + dt.timedelta(days=3)).isoformat()
    ev = tenant_a.post("/evidence", {"content_text": "synthetic report", "classification": "synthetic", "valid_until": soon}).json()
    a = tenant_a.post(f"/vendors/{vid}/assessments", {"conclusion": "acceptable", "summary": "synthetic", "valid_until": str(TODAY + dt.timedelta(days=10)),
                                                      "evidence_ids": [ev["id"]]}).json()
    assert tenant_a.post(f"/vendor-assessments/{a['id']}/review", {"decision": "accepted"}, role="approver").status_code == 200
    with tenant_a.conn() as c:
        assert vendors.overview(c)["vendors"][0]["state"] == "accepted"
        assert vendors.overview(c, today=TODAY + dt.timedelta(days=11))["vendors"][0]["state"] == "assessment_expired"
        c.execute(text("UPDATE evidence SET valid_until = now() - interval '1 day'"))
        assert vendors.overview(c)["vendors"][0]["state"] == "source_expired"
        assert vendors.overview(c)["totals"]["accepted"] == 0
    monkeypatch.setattr(vendors, "VENDOR_CAP", 0)
    assert tenant_a.get("/vendors").json()["complete"] is None
