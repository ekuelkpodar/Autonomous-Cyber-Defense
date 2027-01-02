"""Encryption posture against declared requirements (048) and approved exercise outcomes set against controls (087, 090)."""
import json

from packages.core.db import rows
from packages.risk import encryption, exercises
from tests.test_attack import load as load_techniques
from tests.test_baselines_firewall import _asset
from tests.test_compliance import setup as _controls
from tests.test_exposure import _audit_entries
from tests.test_operator_documents import _append_only, _stored


def _posture(t):
    return {i["asset"]["external_id"]: i for i in t.get("/encryption/posture").json()["items"]}


def test_a_stated_posture_is_compared_with_the_requirement_declared_for_the_assets_criticality(tenant_a, tenant_b):
    tenant_a.seed(events=False)
    web, idp = _asset(tenant_a, "demo-web-01"), _asset(tenant_a, "demo-idp-01")
    before = _audit_entries(tenant_a)
    doc = tenant_a.get("/encryption/posture", role="viewer").json()
    assert _audit_entries(tenant_a) == before and doc["complete"] is True and doc["requirements"] == []
    assert doc["criticalities_without_requirement"] == [1, 2, 3, 4, 5] and doc["totals"]["meets_requirement"] == 0
    assert _posture(tenant_a)["demo-web-01"]["state"] == "no_requirement_for_this_criticality" and "Nothing is measured" in doc["caution"]
    need = {"criticality": 5, "at_rest_required": True, "in_transit_required": True}
    assert tenant_a.post("/encryption/requirements", need, role="analyst").status_code == 403
    assert tenant_a.post("/encryption/requirements", need, role="approver").status_code == 201
    assert tenant_a.post("/encryption/requirements", {"criticality": 4, "at_rest_required": True, "in_transit_required": False},
                         role="approver").status_code == 201
    assert tenant_a.post("/encryption/requirements", {**need, "criticality": 6}, role="approver").status_code == 422
    assert _posture(tenant_a)["demo-web-01"]["state"] == "not_stated"
    say = lambda asset, at_rest, in_transit, role="analyst", t=tenant_a: t.post(  # noqa: E731
        "/encryption/statements", {"asset_id": asset, "at_rest": at_rest, "in_transit": in_transit}, role=role)
    assert say(web, "yes", "yes", role="viewer").status_code == 403
    assert say(web, "maybe", "yes").status_code == 422
    assert say(web, "yes", "unknown").status_code == 201
    assert _posture(tenant_a)["demo-web-01"] | {"asset": None, "statement": None} == {
        "asset": None, "statement": None, "at_rest": "met", "in_transit": "unknown", "state": "posture_unknown"}
    assert say(web, "yes", "no").status_code == 201
    assert _posture(tenant_a)["demo-web-01"]["state"] == "gap"
    made = say(web, "yes", "yes")
    assert made.status_code == 201 and "nothing was measured" in made.json()["kind"]
    assert _posture(tenant_a)["demo-web-01"]["state"] == "meets_requirement"
    # Criticality 4 requires only encryption at rest: "no" in transit is not a gap there.
    assert say(idp, "yes", "no").status_code == 201
    got = _posture(tenant_a)["demo-idp-01"]
    assert got["state"] == "meets_requirement" and got["in_transit"] == "not_required"
    # A newer requirement replaces the earlier one for reading; the earlier row stays.
    assert tenant_a.post("/encryption/requirements", {"criticality": 4, "at_rest_required": True, "in_transit_required": True},
                         role="tenant_admin").status_code == 201
    assert _posture(tenant_a)["demo-idp-01"]["state"] == "gap"
    doc = tenant_a.get("/encryption/posture").json()
    assert doc["items"][0]["asset"]["external_id"] == "demo-idp-01" and doc["totals"]["gap"] == 1 and doc["totals"]["meets_requirement"] == 1
    assert [r["criticality"] for r in doc["requirements"]] == [4, 5] and doc["requirements"][0]["in_transit_required"] is True
    assert say(web, "yes", "yes", t=tenant_b).status_code == 404
    assert tenant_b.get("/encryption/posture").json()["requirements"] == []
    _append_only(tenant_a, "encryption_requirements", "encryption_statements")


def test_a_capped_posture_read_judges_nothing(tenant_a, monkeypatch):
    tenant_a.seed(events=False)
    monkeypatch.setattr(encryption, "ASSET_CAP", 1)
    doc = tenant_a.get("/encryption/posture").json()
    assert doc["complete"] is None and doc["items"] == []


# ---- exercises ------------------------------------------------------------------------------
def _outcome(i, result="detected", **over):
    return {"id": i, "technique": "T1078", "result": result, **over}


def _exercise(outcomes, held_on="2026-11-01", **over):
    return json.dumps({"format": exercises.FORMAT, "synthetic": True, "name": "synthetic exercise", "held_on": held_on,
                       "approval_reference": "SYNTH-APPROVAL-1", "outcomes": outcomes, **over})


def test_exercise_outcomes_are_kept_as_reported_and_set_against_the_controls_they_name(tenant_a, tenant_b):
    controls = _controls(tenant_a)
    refs = sorted(controls)[:2]
    load_techniques(tenant_a)
    send = lambda doc, role="analyst", t=tenant_a: t.post("/exercises", {"document": doc}, role=role)  # noqa: E731
    assert tenant_a.get("/exercises").json()["exercises"] == []
    assert tenant_a.get("/exercises/controls").json()["state"] == "no_exercise_imported"
    for reference in (None, "", "  "):
        r = send(_exercise([_outcome("o1")], approval_reference=reference))
        assert r.status_code == 422 and r.json()["error"]["code"] == "approval_missing"
    assert send(_exercise([_outcome("o1")]), role="viewer").status_code == 403
    first = send(_exercise([_outcome("o1", "not_detected", control_ref=refs[0], procedure="MUST-NOT-BE-STORED", command="MUST-NOT-BE-STORED"),
                            _outcome("o2", "detected", control_ref=refs[0]), _outcome("o3", "blocked", control_ref=refs[1]),
                            _outcome("o4", "not_tested", technique="T9999.999", control_ref="NO-SUCH-CONTROL"),
                            _outcome("o5", "not_detected", technique=None)]))
    assert first.status_code == 201 and first.json()["outcome_count"] == 5, first.text
    assert first.json()["techniques_not_in_bundled_list"] == ["T9999.999"] and first.json()["control_refs_not_linked"] == ["NO-SUCH-CONTROL"]
    assert "MUST-NOT-BE-STORED" not in _stored(tenant_a, "exercise_imports", "exercise_outcomes")
    before = _audit_entries(tenant_a)
    listed = tenant_a.get("/exercises", role="viewer").json()
    assert listed["exercises"][0]["results"] == {"not_detected": 2, "detected": 1, "blocked": 1, "not_tested": 1} and "ran nothing" in listed["caution"]
    view = tenant_a.get("/exercises/controls", role="viewer").json()
    assert _audit_entries(tenant_a) == before
    got = {c["control"]["control_ref"]: c for c in view["controls"]}
    assert got[refs[0]]["state"] == "gap_reported" and got[refs[0]]["results"]["not_detected"] == 1 and got[refs[0]]["results"]["detected"] == 1
    assert got[refs[1]]["state"] == "detected_or_blocked_in_this_exercise" and view["controls"][0]["control"]["control_ref"] == refs[0]
    assert got[refs[0]]["outcomes"][0]["technique_name"] and got[refs[0]]["outcomes"][0]["technique_in_bundled_list"] is True
    assert view["totals"] == {"controls_named": 2, "gap_reported": 1, "named_but_not_tested": 0, "detected_or_blocked_in_this_exercise": 1,
                              "outcomes_naming_no_control": 1, "outcomes_whose_control_reference_was_not_linked": 1}
    assert "not the control's evidence status" in view["wording"]
    with tenant_a.conn() as c:
        kept = rows(c, "SELECT technique_id, technique_in_bundled_list FROM exercise_outcomes WHERE outcome_ref = 'o4'")[0]
    assert kept["technique_id"] == "T9999.999" and kept["technique_in_bundled_list"] is False           # kept as stated, not corrected
    # A later exercise is the one the control view shows; an earlier one arriving late is not.
    assert send(_exercise([_outcome("p1", "detected", control_ref=refs[0])], held_on="2026-12-01")).status_code == 201
    assert send(_exercise([_outcome("q1", "not_detected", control_ref=refs[1])], held_on="2026-01-01")).status_code == 201
    view = tenant_a.get("/exercises/controls").json()
    assert view["exercise"]["held_on"] == "2026-12-01" and [c["state"] for c in view["controls"]] == ["detected_or_blocked_in_this_exercise"]
    assert len(tenant_a.get("/exercises").json()["exercises"]) == 3
    # The other tenant has its own controls under the same references: its outcomes link to its own, never to these.
    other = _controls(tenant_b)
    assert send(_exercise([_outcome("o1", "not_detected", control_ref=refs[0])]), t=tenant_b).status_code == 201
    linked = tenant_b.get("/exercises/controls").json()["controls"][0]["control"]["id"]
    assert linked == other[refs[0]]["id"] != controls[refs[0]]["id"]
    _append_only(tenant_a, "exercise_imports", "exercise_outcomes")


def test_an_outcome_list_that_cannot_be_read_is_refused_whole(tenant_a, monkeypatch):
    bad = ["no", _exercise([_outcome("o1")], held_on="yesterday"), _exercise([_outcome("o1")], held_on="2026-13-01"), _exercise([_outcome("o1")], name=""),
           _exercise([_outcome("o1", "succeeded")]), _exercise([_outcome("o1"), _outcome("o1")]), _exercise([_outcome("o1", technique="T" * 21)]),
           _exercise([_outcome("o1", control_ref="c" * 101)]), _exercise(["x"]), _exercise([_outcome("")])]
    for document in bad:
        r = tenant_a.post("/exercises", {"document": document})
        assert r.status_code == 422, (document[:70], r.text)
    # Without a technique list nothing is said about an identifier.
    monkeypatch.setattr(exercises, "technique_list_loaded", lambda conn: False)
    unchecked = tenant_a.post("/exercises", {"document": _exercise([_outcome("o1", technique="T9999.999")], name="unchecked")})
    assert unchecked.status_code == 201 and unchecked.json()["techniques_not_in_bundled_list"] is None, unchecked.text
    with tenant_a.conn() as c:
        assert rows(c, "SELECT technique_in_bundled_list AS k FROM exercise_outcomes")[0]["k"] is None
    monkeypatch.setattr(exercises, "MAX_OUTCOMES", 1)
    assert tenant_a.post("/exercises", {"document": _exercise([_outcome("o1"), _outcome("o2")])}).status_code == 422
    assert len(tenant_a.get("/exercises").json()["exercises"]) == 1
