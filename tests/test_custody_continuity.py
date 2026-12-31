"""Custody chain of evidence (072) and continuity objectives with exercise records (079)."""
import datetime as dt
from pathlib import Path

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from packages.core import custody
from packages.core.db import rows
from packages.risk import continuity
from tests.test_exposure import _audit_entries

TODAY = dt.datetime.now(dt.UTC).date()


def _held(t, content="synthetic evidence text"):
    r = t.post("/evidence", {"content_text": content, "classification": "synthetic", "description": "synthetic"})
    assert r.status_code == 201, r.text
    return r.json()


def test_custody_chain_records_reads_handovers_and_checks_in_order(tenant_a, tenant_b):
    ev = _held(tenant_a)
    path = f"/evidence/{ev['id']}/custody"
    first = tenant_a.get(path, role="viewer").json()
    assert first["registered"]["action"] == "registered" and first["entries"] == [] and first["complete"] is True
    assert first["last_check"] == {"state": "never_checked", "pass": None} and first["current_holder"]["holder"].startswith("this platform")
    assert first["evidence"]["copy_held_here"] is True and "content_path" not in str(first)
    # Reading the chain is not a read of the record; reading the record is, and each one is an entry.
    assert tenant_a.get(f"/evidence/{ev['id']}", role="auditor").status_code == 200
    assert tenant_a.get(f"/evidence/{ev['id']}").status_code == 200
    ok = tenant_a.post(path + "/checks", {})
    assert ok.status_code == 201 and ok.json()["action"] == "copy_matches" and ok.json()["pass"] is True and ok.json()["observed_sha256"] == ev["sha256"]
    moved = tenant_a.post(path + "/transfers", {"holder": "case locker 3 (synthetic)", "note": "handed over"})
    assert moved.status_code == 201 and moved.json()["holder"] == "case locker 3 (synthetic)"
    doc = tenant_a.get(path).json()
    assert [e["action"] for e in doc["entries"]] == ["accessed", "accessed", "copy_matches", "transferred"]
    assert doc["counts"] == {"accessed": 2, "transferred": 1, "checks": 1}
    assert doc["current_holder"]["holder"] == "case locker 3 (synthetic)" and doc["last_check"]["state"] == "copy_matches" and doc["last_check"]["pass"] is True
    assert len({e["actor_id"] for e in doc["entries"]}) == 2 and "does not show how the original was collected" in doc["wording"]
    # A role that cannot write evidence can do neither, and another tenant sees no such record.
    assert tenant_a.post(path + "/transfers", {"holder": "x"}, role="viewer").status_code == 403
    assert tenant_a.post(path + "/checks", {}, role="auditor").status_code == 403
    assert tenant_b.get(path).status_code == 404 and tenant_b.post(path + "/checks", {}).status_code == 404
    assert tenant_b.post(path + "/transfers", {"holder": "x"}).status_code == 404
    assert tenant_a.post(path + "/transfers", {"holder": ""}).status_code == 422
    with tenant_b.conn() as c:
        assert rows(c, "SELECT 1 FROM evidence_custody") == []
    # Entries cannot be changed or removed by the application.
    for statement in ("UPDATE evidence_custody SET action = 'copy_matches'", "DELETE FROM evidence_custody"):
        with pytest.raises(DBAPIError), tenant_a.conn() as c:
            c.execute(text(statement))


def test_a_changed_missing_or_absent_copy_is_never_a_pass(tenant_a, monkeypatch):
    ev = _held(tenant_a, "synthetic evidence that will be altered")
    with tenant_a.conn() as c:
        held = Path(rows(c, "SELECT content_path FROM evidence WHERE id = CAST(:i AS uuid)", i=ev["id"])[0]["content_path"])
    original = held.read_bytes()
    held.write_bytes(original + b"!")
    path = f"/evidence/{ev['id']}/custody"
    differs = tenant_a.post(path + "/checks", {}).json()
    assert differs["action"] == "copy_differs" and differs["pass"] is False and differs["observed_sha256"] != ev["sha256"]
    assert tenant_a.get(path).json()["last_check"]["pass"] is False
    held.unlink()
    gone = tenant_a.post(path + "/checks", {}).json()
    assert gone["action"] == "copy_missing" and gone["pass"] is False and gone["observed_sha256"] is None
    held.write_bytes(original)
    assert tenant_a.post(path + "/checks", {}).json()["action"] == "copy_matches"
    assert [e["action"] for e in tenant_a.get(path).json()["entries"]] == ["copy_differs", "copy_missing", "copy_matches"]
    # A record with a location and a digest only: nothing here to check, which is not a pass.
    far = tenant_a.post("/evidence", {"uri": "fixture://elsewhere/1", "sha256": "a" * 64, "classification": "synthetic"}).json()
    absent = tenant_a.post(f"/evidence/{far['id']}/custody/checks", {}).json()
    assert absent["action"] == "copy_not_held" and absent["pass"] is None
    assert tenant_a.get(f"/evidence/{far['id']}/custody").json()["last_check"]["pass"] is None
    # A stored path outside the tenant's evidence directory is never opened.
    with tenant_a.conn() as c:
        assert custody.check(c, tenant_a.id, tenant_a.h("analyst") and rows(c, "SELECT id FROM users LIMIT 1")[0]["id"],
                             {**ev, "content_path": "/etc/hostname"}, "/nonexistent", None)["action"] == "copy_missing"
    # A capped read judges nothing.
    monkeypatch.setattr(custody, "ENTRY_CAP", 1)
    capped = tenant_a.get(path).json()
    assert capped["complete"] is None and capped["last_check"] is None and capped["current_holder"] is None and len(capped["entries"]) == 1


def _services(t):
    r = t.post("/imports/assets", {
        "services": [{"external_id": "front", "name": "Front", "rto_minutes": 60, "rpo_minutes": 15},
                     {"external_id": "auth", "name": "Auth", "rto_minutes": 240, "rpo_minutes": 60},
                     {"external_id": "cache", "name": "Cache"}, {"external_id": "fast", "name": "Fast", "rto_minutes": 30}],
        "dependencies": [{"service": "front", "depends_on": "auth", "dependency_type": "runtime", "redundant": False},
                         {"service": "front", "depends_on": "cache", "dependency_type": "runtime", "redundant": True},
                         {"service": "front", "depends_on": "fast", "dependency_type": "runtime", "redundant": False}]})
    assert r.status_code == 201, r.text
    return {s["service"]["external_id"]: s for s in t.get("/continuity/services").json()["services"]}


def test_objectives_conflicts_and_exercises_are_derived_from_what_was_stated(tenant_a, tenant_b):
    got = _services(tenant_a)
    front = got["front"]
    assert front["objectives"] == {"rto_minutes": 60, "rpo_minutes": 15, "stated": "both"} and got["cache"]["objectives"]["stated"] == "none"
    assert got["fast"]["objectives"]["stated"] == "one"
    # Auth states a longer recovery time than Front, which depends on it; Cache states none; Fast is quicker and is no conflict.
    assert front["dependencies_with_longer_stated_rto"] == [{"depends_on": "Auth", "its_stated_rto_minutes": 240, "declared_redundant": False}]
    assert front["dependencies_without_stated_rto"] == ["Cache"]
    assert front["exercise"] == "none_recorded" and front["last_exercise"] is None and front["days_since_last_exercise"] is None
    before = _audit_entries(tenant_a)
    doc = tenant_a.get("/continuity/services", role="viewer").json()
    assert doc["totals"] == {"services": 4, "both_objectives_stated": 2, "no_objective_stated": 1, "exercise_within_period": 0, "no_exercise_recorded": 4}
    assert _audit_entries(tenant_a) == before and "not a measurement" in doc["caution"]
    sid = front["service"]["id"]
    body = {"service_id": sid, "kind": "tabletop", "held_on": str(TODAY - dt.timedelta(days=10)), "scenario": "synthetic loss of the auth service",
            "recovery_minutes": 90, "data_loss_minutes": 10}
    assert tenant_a.post("/continuity/exercises", body, role="viewer").status_code == 403
    made = tenant_a.post("/continuity/exercises", body)
    assert made.status_code == 201, made.text
    assert made.json()["recovery_time"] == {"recorded_minutes": 90, "objective_then": 60, "result": "not_met"}
    assert made.json()["data_loss"] == {"recorded_minutes": 10, "objective_then": 15, "result": "met"}
    now = {s["service"]["external_id"]: s for s in tenant_a.get("/continuity/services").json()["services"]}
    assert now["front"]["exercise"] == "within_period" and now["front"]["days_since_last_exercise"] == 10
    assert now["front"]["last_exercise"]["recovery_time"]["result"] == "not_met"
    assert {s["service"]["external_id"]: s for s in tenant_a.get("/continuity/services", params={"within_days": 5}).json()["services"]}["front"]["exercise"] == "older_than_period"
    # What was not measured or has no objective is said, never counted as met.
    cache = tenant_a.post("/continuity/exercises", {"service_id": got["cache"]["service"]["id"], "kind": "restore_test", "held_on": str(TODAY),
                                                    "scenario": "synthetic restore", "recovery_minutes": 5}).json()
    assert cache["recovery_time"]["result"] == "no_objective_stated" and cache["data_loss"]["result"] == "no_objective_stated"
    fast = tenant_a.post("/continuity/exercises", {"service_id": got["fast"]["service"]["id"], "kind": "failover_test", "held_on": str(TODAY),
                                                   "scenario": "synthetic failover"}).json()
    assert fast["recovery_time"]["result"] == "not_measured"
    # A later change of the objective does not rewrite what the record was compared with; the change is flagged.
    tenant_a.post("/imports/assets", {"services": [{"external_id": "front", "name": "Front", "rto_minutes": 120, "rpo_minutes": 15}]})
    detail = tenant_a.get(f"/continuity/services/{sid}").json()
    assert detail["objectives"]["rto_minutes"] == 120 and len(detail["exercises"]) == 1
    assert detail["exercises"][0]["recovery_time"] == {"recorded_minutes": 90, "objective_then": 60, "result": "not_met"}
    assert detail["exercises"][0]["objectives_changed_since"] is True


def test_an_exercise_record_refuses_what_it_cannot_stand_on(tenant_a, tenant_b):
    got = _services(tenant_a)
    sid = got["front"]["service"]["id"]
    base = {"service_id": sid, "kind": "tabletop", "held_on": str(TODAY), "scenario": "synthetic"}
    assert tenant_a.post("/continuity/exercises", {**base, "held_on": str(TODAY + dt.timedelta(days=2))}).status_code == 422
    assert tenant_a.post("/continuity/exercises", {**base, "held_on": "1999-12-31"}).status_code == 422
    assert tenant_a.post("/continuity/exercises", {**base, "recovery_minutes": -1}).status_code == 422
    assert tenant_a.post("/continuity/exercises", {**base, "kind": "real_outage"}).status_code == 422
    # Another tenant's service or evidence is not found, and nothing is stored for either.
    other_ev = _held(tenant_b)["id"]
    assert tenant_b.post("/continuity/exercises", base).status_code == 404
    assert tenant_a.post("/continuity/exercises", {**base, "evidence_id": other_ev}).status_code == 404
    assert tenant_b.get(f"/continuity/services/{sid}").status_code == 404
    own_ev = _held(tenant_a)["id"]
    ok = tenant_a.post("/continuity/exercises", {**base, "evidence_id": own_ev})
    assert ok.status_code == 201 and ok.json()["evidence_id"] == own_ev
    with tenant_a.conn() as c:
        assert len(rows(c, "SELECT 1 FROM continuity_exercises")) == 1
    with tenant_b.conn() as c:
        assert rows(c, "SELECT 1 FROM continuity_exercises") == []
    for statement in ("UPDATE continuity_exercises SET recovery_minutes = 1", "DELETE FROM continuity_exercises"):
        with pytest.raises(DBAPIError), tenant_a.conn() as c:
            c.execute(text(statement))


def test_a_capped_continuity_read_judges_nothing(tenant_a, monkeypatch):
    _services(tenant_a)
    monkeypatch.setattr(continuity, "SERVICE_CAP", 2)
    doc = tenant_a.get("/continuity/services").json()
    assert doc["complete"] is None and doc["services"] == [] and "nothing is judged" in doc["reason"]
