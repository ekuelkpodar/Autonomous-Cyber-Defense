"""Imported SARIF results (031) and backup records with restore-test evidence (078)."""
import datetime as dt
import json
from pathlib import Path

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from packages.connectors import sarif
from packages.core.db import rows
from packages.risk import backups, codescan
from tests.test_custody_continuity import TODAY, _held, _services

FIXTURE = (Path(__file__).parent.parent / "fixtures" / "synthetic" / "sarif" / "demo_scan.sarif").read_text()
NOW = dt.datetime.now(dt.UTC)


def _send(t, content, repository="synthetic-repo", role="analyst", **more):
    return t.post("/imports/sarif", {"repository": repository, "content": content, "classification": "synthetic", **more}, role=role)


def _doc(results, tool="synthetic-analyzer"):
    return json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": tool}}, "results": results}]})


def _res(rule, path, line, level="warning", **more):
    return {"ruleId": rule, "level": level, "message": {"text": "SECRET-LOOKING TEXT that must never be stored"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": path}, "region": {"startLine": line, "snippet": {"text": "password = 'x'"}}}}], **more}


def test_a_sarif_file_is_stored_as_allow_listed_metadata_with_every_result_accounted_for(tenant_a, tenant_b):
    assert "SYNTHETIC" in FIXTURE
    assert _send(tenant_a, FIXTURE, role="viewer").status_code == 403
    r = _send(tenant_a, FIXTURE, commit_ref="abc123")
    assert r.status_code == 201, r.text
    run = r.json()["runs"][0]
    # Six results: four stored (one of them suppressed in the file), one that reports no problem, one without a location.
    assert (run["results_total"], run["stored"], run["rejected"]) == (6, 4, 1) and run["skipped"] == {"kind pass: not a reported problem": 1}
    assert run["rejected_shown"] == [{"index": 5, "reason": "no usable file location"}] and run["tool_version"] == "0.0.1"
    assert run["stored"] + sum(run["skipped"].values()) + run["rejected"] == run["results_total"]
    # The same file again is the same import, not a second one.
    again = _send(tenant_a, FIXTURE)
    assert again.status_code == 200 and again.json()["runs"][0]["import_id"] == run["import_id"] and again.json()["runs"][0]["already_imported_at"]
    doc = tenant_a.get("/code-scans", role="viewer").json()
    assert doc["complete"] is True and len(doc["items"]) == 1
    item = doc["items"][0]
    assert (item["repository"], item["tool"], item["reported"], item["suppressed_in_file"]) == ("synthetic-repo", "synthetic-analyzer", 3, 1)
    assert item["by_level"] == {"error": 1, "warning": 2, "note": 0, "none": 0} and item["compared_with_previous"] is None
    assert item["results_shown"][0] == {"rule_id": "SYN-001", "level": "error", "path": "src/synthetic/login.py", "line": 12, "suppressed": False}
    assert "ran no analysis" in doc["caution"] and item["latest_import"]["classification"] == "synthetic"
    assert tenant_b.get("/code-scans").json()["items"] == []
    with tenant_b.conn() as c:
        assert rows(c, "SELECT 1 FROM code_findings") == [] and rows(c, "SELECT 1 FROM code_scan_imports") == []
    for statement in ("UPDATE code_findings SET level = 'none'", "DELETE FROM code_findings", "DELETE FROM code_scan_imports"):
        with pytest.raises(DBAPIError), tenant_a.conn() as c:
            c.execute(text(statement))


def test_no_message_or_code_is_kept_and_the_next_import_is_compared_by_rule_file_and_line(tenant_a):
    first = _doc([_res("R1", "a.py", 1, "error"), _res("R2", "b.py", 2), _res("R3", "c.py", 3), _res("R1", "a.py", 1, "error")])
    out = _send(tenant_a, first).json()["runs"][0]
    assert out["stored"] == 3 and out["skipped"] == {sarif.REPEAT: 1}
    with tenant_a.conn() as c:
        stored = json.dumps([dict(r) for r in rows(c, "SELECT * FROM code_findings")] + [dict(r) for r in rows(c, "SELECT * FROM code_scan_imports")], default=str)
    assert "SECRET-LOOKING" not in stored and "password" not in stored
    second = _doc([_res("R1", "a.py", 1, "error"), _res("R2", "b.py", 9), _res("R4", "d.py", 4, suppressions=[{"kind": "external"}])])
    assert _send(tenant_a, second).status_code == 201
    item = tenant_a.get("/code-scans").json()["items"][0]
    # R2 moved from line 2 to 9: one gone and one new, as the caution says. R3 is gone. R4 is suppressed in the file and not counted.
    assert item["compared_with_previous"]["new"] == 1 and item["compared_with_previous"]["no_longer_reported"] == 2
    assert item["compared_with_previous"]["in_both"] == 1 and item["reported"] == 2 and item["suppressed_in_file"] == 1
    assert "a line that moved" in tenant_a.get("/code-scans").json()["caution"]
    # Another tool or repository is its own row.
    assert _send(tenant_a, _doc([_res("X", "a.py", 1)], tool="other-synthetic-tool")).status_code == 201
    assert _send(tenant_a, first, repository="second-synthetic-repo").status_code == 201
    assert len(tenant_a.get("/code-scans").json()["items"]) == 3


@pytest.mark.parametrize("content, said", [
    ("not json", "not JSON"), ("[]", "Not a SARIF 2.1.0"), (json.dumps({"version": "2.0.0", "runs": []}), "Not a SARIF 2.1.0"),
    (json.dumps({"version": "2.1.0", "runs": []}), "runs"), (json.dumps({"version": "2.1.0", "runs": [{"results": []}]}), "names no tool"),
    (json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "t"}}, "results": {}}]}), "not a list"),
    (json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "t"}}}, {"tool": {"driver": {"name": "t"}}}]}), "same tool"),
])
def test_a_file_that_is_not_sarif_is_refused_and_nothing_is_stored(tenant_a, content, said):
    r = _send(tenant_a, content)
    assert r.status_code == 422 and said in r.json()["error"]["message"], r.text
    with tenant_a.conn() as c:
        assert rows(c, "SELECT 1 FROM code_scan_imports") == []


def test_odd_results_are_rejected_one_by_one_and_limits_refuse_the_whole_file(tenant_a, monkeypatch):
    odd = [_res("ok", "a.py", 1), "text", {"ruleId": 5}, _res("x", "a.py", 0), _res("x", "a.py", True), _res("x", "a.py", 1, level="fatal"),
           _res("x\u0000y", "a.py", 1), _res("x", "", 1), {**_res("x", "a.py", 1), "kind": "strange"}, _res("y" * 201, "a.py", 1),
           {"rule": {"id": "via-rule"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "z.py"}}}]}]
    run = sarif.parse(_doc(odd))[1][0]
    assert [f["rule_id"] for f in run.findings] == ["ok", "via-rule"] and run.findings[1] == {
        "rule_id": "via-rule", "level": "warning", "path": "z.py", "line": None, "suppressed": False}
    assert len(run.rejected) == 9 and len(run.findings) + len(run.rejected) + sum(run.skipped.values()) == run.results_total == 11
    out = _send(tenant_a, _doc(odd))
    assert out.status_code == 201 and out.json()["runs"][0]["stored"] == 2
    monkeypatch.setattr(sarif, "MAX_RESULTS", 2)
    big = _send(tenant_a, _doc([_res("a", "a.py", i) for i in range(1, 4)]), repository="big")
    assert big.status_code == 422 and "refused, not read in part" in big.json()["error"]["message"]
    monkeypatch.setattr(codescan, "FINDING_CAP", 1)
    capped = tenant_a.get("/code-scans").json()["items"][0]
    assert capped["complete"] is None and "reported" not in capped


def test_backup_records_are_statements_set_next_to_the_objective_and_the_restore_test(tenant_a, tenant_b):
    got = _services(tenant_a)
    front, auth = got["front"]["service"]["id"], got["auth"]["service"]["id"]
    empty = {s["service"]["external_id"]: s for s in tenant_a.get("/backups/services", role="viewer").json()["services"]}
    assert empty["front"]["backup_against_recovery_point_objective"] == "no_backup_recorded" and empty["front"]["restore_test"] == {"state": "none_recorded"}
    body = {"service_id": front, "taken_at": (NOW - dt.timedelta(minutes=5)).isoformat(), "label": "synthetic nightly dump", "declared_sha256": "b" * 64,
            "encrypted": True, "location_kind": "other_site"}
    assert tenant_a.post("/backups/records", body, role="viewer").status_code == 403
    made = tenant_a.post("/backups/records", body)
    assert made.status_code == 201 and made.json()["digest"] == "declared", made.text
    assert tenant_a.post("/backups/records", {"service_id": auth, "taken_at": (NOW - dt.timedelta(hours=5)).isoformat(), "label": "synthetic weekly"}).status_code == 201
    assert tenant_a.post("/backups/records", {"service_id": got["cache"]["service"]["id"], "taken_at": NOW.isoformat(), "label": "synthetic"}).status_code == 201
    doc = tenant_a.get("/backups/services").json()
    now = {s["service"]["external_id"]: s for s in doc["services"]}
    # Front states a recovery point of 15 minutes and Auth of 60; Cache states none.
    assert now["front"]["backup_against_recovery_point_objective"] == "within_objective" and now["front"]["latest_backup"]["digest"] == "declared"
    assert now["front"]["latest_backup"]["encrypted"] == "stated_yes" and now["front"]["latest_backup"]["location_kind"] == "other_site"
    assert now["auth"]["backup_against_recovery_point_objective"] == "older_than_objective" and now["auth"]["latest_backup"]["digest"] == "none_stated"
    assert now["auth"]["latest_backup"]["encrypted"] == "not_stated" and now["auth"]["latest_backup"]["location_kind"] == "not_stated"
    assert now["cache"]["backup_against_recovery_point_objective"] == "no_objective_stated" and now["fast"]["latest_backup"] is None
    assert "declared, not verified" in doc["caution"]
    # A restore test without evidence, then one with evidence that was never checked, then checked.
    ex = {"service_id": front, "kind": "restore_test", "held_on": str(TODAY), "scenario": "synthetic restore of the nightly dump", "recovery_minutes": 20}
    assert tenant_a.post("/continuity/exercises", ex).status_code == 201
    seen = lambda: {s["service"]["external_id"]: s for s in tenant_a.get("/backups/services").json()["services"]}["front"]["restore_test"]  # noqa: E731
    assert seen()["state"] == "recorded" and seen()["evidence"] == {"state": "none_attached"} and seen()["held_after_latest_backup"] is True
    ev = _held(tenant_a, "synthetic restore log")
    assert tenant_a.post("/continuity/exercises", {**ex, "evidence_id": ev["id"]}).status_code == 201
    assert seen()["evidence"] == {"state": "never_checked", "evidence_id": ev["id"]}
    assert tenant_a.post(f"/evidence/{ev['id']}/custody/checks", {}).json()["action"] == "copy_matches"
    assert seen()["evidence"]["state"] == "copy_matches"
    assert tenant_a.get("/backups/services").json()["totals"] == {"services": 4, "with_a_backup_record": 3, "with_a_restore_test": 1, "restore_test_evidence_copy_matches": 1}
    # A tabletop is not a restore test.
    assert tenant_a.post("/continuity/exercises", {"service_id": auth, "kind": "tabletop", "held_on": str(TODAY), "scenario": "synthetic"}).status_code == 201
    assert {s["service"]["external_id"]: s for s in tenant_a.get("/backups/services").json()["services"]}["auth"]["restore_test"] == {"state": "none_recorded"}
    # Refusals: the future, another tenant's service, a malformed digest. Nothing of this tenant is visible to the other.
    assert tenant_a.post("/backups/records", {**body, "taken_at": (NOW + dt.timedelta(hours=2)).isoformat()}).status_code == 422
    assert tenant_b.post("/backups/records", body).status_code == 404
    assert tenant_a.post("/backups/records", {**body, "declared_sha256": "xyz"}).status_code == 422
    assert tenant_a.post("/backups/records", {**body, "taken_at": "2026-01-01T00:00:00"}).status_code == 422
    assert tenant_b.get("/backups/services").json()["services"] == []
    with tenant_b.conn() as c:
        assert rows(c, "SELECT 1 FROM backup_records") == []
    for statement in ("UPDATE backup_records SET encrypted = true", "DELETE FROM backup_records"):
        with pytest.raises(DBAPIError), tenant_a.conn() as c:
            c.execute(text(statement))


def test_a_capped_backup_read_judges_nothing(tenant_a, monkeypatch):
    _services(tenant_a)
    monkeypatch.setattr(backups, "SERVICE_CAP", 1)
    doc = tenant_a.get("/backups/services").json()
    assert doc["complete"] is None and doc["services"] == []
