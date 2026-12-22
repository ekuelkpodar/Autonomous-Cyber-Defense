"""T15: missing or expired compliance evidence is unknown / expired, never an automatic pass.
Also covers the control and obligation catalog (081), status evaluation (082) and the reviewer
workflow and export (083)."""
import io
import json
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from sqlalchemy import text

from apps.api.settings import DEV_EXPORT_KEY
from packages.compliance import service as svc
from packages.compliance.status import STATES, control_gap, control_status, obligation_status
from packages.core.cases import verify_bundle
from packages.core.db import rows

ROOT = Path(__file__).resolve().parents[1]
CATALOG = json.loads((ROOT / "fixtures/synthetic/demo_compliance.json").read_text())
NOW = datetime(2026, 12, 1, tzinfo=UTC)
FUTURE = "2099-01-01T00:00:00Z"


def setup(t) -> dict[str, dict]:
    r = t.post("/imports/compliance", CATALOG)
    assert r.status_code == 201, r.text
    return {c["control_ref"]: c for c in t.get("/controls").json()["items"]}


def status(t, control) -> str:
    return t.get(f"/controls/{control['id']}").json()["status"]


def evidence(t, text_="synthetic evidence", valid_until=FUTURE) -> dict:
    body = {"content_text": text_, "classification": "synthetic", "description": text_}
    if valid_until:
        body["valid_until"] = valid_until
    r = t.post("/evidence", body)
    assert r.status_code == 201, r.text
    return r.json()


def submit(t, control, ev, result="pass", accept=True) -> dict:
    r = t.post(f"/controls/{control['id']}/evidence", {"evidence_id": ev["id"], "result": result})
    assert r.status_code == 201, r.text
    if accept:
        rv = t.post(f"/control-evidence/{r.json()['id']}/review", {"decision": "accept"}, role="approver")
        assert rv.status_code == 200 and rv.json()["outcome"] == "accepted", rv.text
    return r.json()


# ---- pure rules -----------------------------------------------------------------------------
link_st = st.fixed_dictionaries({
    "review_status": st.sampled_from(["pending", "accepted", "rejected"]),
    "result": st.sampled_from(["pass", "fail"]),
    "valid_until": st.one_of(st.none(), st.integers(-400, 400).map(lambda d: NOW + timedelta(days=d))),
    "integrity_ok": st.sampled_from([None, True, False])})
exc_st = st.fixed_dictionaries({
    "review_status": st.sampled_from(["pending", "accepted", "rejected"]),
    "expires_at": st.integers(-400, 400).map(lambda d: NOW + timedelta(days=d))})


@settings(max_examples=400, deadline=None)
@given(st.lists(link_st, max_size=6), st.lists(exc_st, max_size=3))
def test_t15_pass_requires_accepted_current_intact_evidence(links, excs):
    out = control_status(links, excs, NOW)
    assert out["status"] in STATES
    good = [li for li in links if li["review_status"] == "accepted" and li["integrity_ok"] is not False
            and li["valid_until"] is not None and li["valid_until"] > NOW]
    if out["status"] == "pass":
        assert good and all(li["result"] == "pass" for li in good)
        assert out["status_valid_until"] == min(li["valid_until"] for li in good)
    if out["status"] == "exception":
        assert any(e["review_status"] == "accepted" and e["expires_at"] > NOW for e in excs)
    # Once every validity period and exception has run out, nothing reads as pass, fail or exception.
    later = control_status(links, excs, NOW + timedelta(days=401))
    assert later["status"] in ("not_assessed", "unknown", "expired")
    assert control_status(links, excs, NOW) == out          # deterministic


def test_t15_status_rules_by_example():
    ok = {"review_status": "accepted", "result": "pass", "valid_until": NOW + timedelta(days=1), "integrity_ok": True}
    assert control_status([], [], NOW)["status"] == "not_assessed"
    assert control_status([{**ok, "review_status": "pending"}], [], NOW)["status"] == "unknown"
    assert control_status([{**ok, "review_status": "rejected"}], [], NOW)["status"] == "unknown"
    assert control_status([{**ok, "valid_until": None}], [], NOW)["status"] == "unknown"
    assert control_status([{**ok, "integrity_ok": False}], [], NOW)["status"] == "unknown"
    assert control_status([ok], [], NOW)["status"] == "pass"
    assert control_status([ok], [], NOW + timedelta(days=1))["status"] == "expired"   # the boundary is exclusive
    assert control_status([ok, {**ok, "result": "fail"}], [], NOW)["status"] == "fail"
    exc = {"review_status": "accepted", "expires_at": NOW + timedelta(days=5)}
    assert control_status([{**ok, "result": "fail"}], [exc], NOW)["status"] == "exception"
    assert control_status([{**ok, "result": "fail"}], [{**exc, "review_status": "pending"}], NOW)["status"] == "fail"
    assert control_status([], [exc], NOW + timedelta(days=5))["status"] == "not_assessed"
    # Obligations: the worst reviewed control decides; unreviewed applicability or mappings never pass.
    assert obligation_status("not_reviewed", ["pass"], 0)["status"] == "not_assessed"
    assert obligation_status("applicable", [], 2)["status"] == "not_assessed"
    assert obligation_status("applicable", ["pass", "pass"], 1)["status"] == "pass"
    assert obligation_status("applicable", ["pass", "not_assessed"], 0)["status"] == "not_assessed"
    assert obligation_status("applicable", ["pass", "exception", "expired"], 0)["status"] == "expired"
    assert obligation_status("applicable", ["unknown", "fail"], 0)["status"] == "fail"
    assert obligation_status("not_applicable", ["fail"], 0)["status"] == "not_applicable"


# ---- through the API ------------------------------------------------------------------------
def test_t15_missing_evidence_is_never_a_pass(tenant_a):
    controls = setup(tenant_a)
    assert len(controls) == 6 and {c["status"] for c in controls.values()} == {"not_assessed"}
    obligations = tenant_a.get("/obligations").json()["items"]
    assert len(obligations) == 3 and {o["status"] for o in obligations} == {"not_assessed"}
    s = tenant_a.get("/compliance/summary").json()
    assert s["controls"]["by_status"] == {"not_assessed": 6, "unknown": 0, "pass": 0, "fail": 0, "exception": 0, "expired": 0}
    assert "not a certification" in s["disclaimer"]
    c = controls["SB-01"]
    # Evidence with no validity period cannot support a control.
    r = tenant_a.post(f"/controls/{c['id']}/evidence", {"evidence_id": evidence(tenant_a, valid_until=None)["id"], "result": "pass"})
    assert r.status_code == 422 and r.json()["error"]["code"] == "validity_required"
    assert status(tenant_a, c) == "not_assessed"
    # Submitted but not reviewed: unknown.
    link = submit(tenant_a, c, evidence(tenant_a), accept=False)
    assert status(tenant_a, c) == "unknown"
    # The submitter cannot accept their own evidence, whatever their role; analysts cannot review at all.
    assert tenant_a.post(f"/control-evidence/{link['id']}/review", {"decision": "accept"}).status_code == 403
    other = tenant_a.post(f"/controls/{controls['SB-02']['id']}/evidence",
                          {"evidence_id": evidence(tenant_a, "admin note")["id"], "result": "pass"}, role="tenant_admin").json()
    r = tenant_a.post(f"/control-evidence/{other['id']}/review", {"decision": "accept"}, role="tenant_admin")
    assert r.status_code == 409 and r.json()["outcome"] == "self_review_refused"
    assert status(tenant_a, controls["SB-02"]) == "unknown"
    # Rejected evidence does not count either.
    assert tenant_a.post(f"/control-evidence/{other['id']}/review", {"decision": "reject"}, role="approver").json()["outcome"] == "rejected"
    assert status(tenant_a, controls["SB-02"]) == "unknown"
    assert tenant_a.post(f"/control-evidence/{other['id']}/review", {"decision": "accept"}, role="approver").status_code == 409
    # Accepted by a second person: pass, until the evidence expires.
    assert tenant_a.post(f"/control-evidence/{link['id']}/review", {"decision": "accept"}, role="approver").json()["outcome"] == "accepted"
    d = tenant_a.get(f"/controls/{c['id']}").json()
    assert d["status"] == "pass" and d["status_valid_until"].startswith("2099-01-01") and d["evidence"][0]["integrity_ok"] is True
    # The obligation still does not pass: nobody reviewed its applicability or its mappings.
    ob = next(o for o in tenant_a.get("/obligations").json()["items"] if o["obligation_ref"] == "SYN-POLICY-1")
    assert ob["status"] == "not_assessed" and ob["mapped_controls"] == 3 and ob["reviewed_mappings"] == 0
    body = {"applicability": "applicable", "rationale": "Applies to all synthetic demo systems.", "reviewed_control_ids": [c["id"]]}
    assert tenant_a.post(f"/obligations/{ob['id']}/review", body).status_code == 403          # analyst
    r = tenant_a.post(f"/obligations/{ob['id']}/review", {**body, "reviewed_control_ids": [controls["SB-06"]["id"]]}, role="approver")
    assert r.status_code == 422                                                                 # not mapped to it
    r = tenant_a.post(f"/obligations/{ob['id']}/review", body, role="approver").json()
    assert r["status"] == "pass" and "2 draft mapping(s) are not counted" in r["reason"]
    # Reviewing the remaining mappings brings in controls with no evidence: no longer a pass.
    all_ids = [controls[k]["id"] for k in ("SB-01", "SB-02", "SB-03")]
    r = tenant_a.post(f"/obligations/{ob['id']}/review", {**body, "reviewed_control_ids": all_ids}, role="approver").json()
    assert r["status"] == "unknown" and r["control_counts"] == {"not_assessed": 1, "unknown": 1, "pass": 1}
    assert tenant_a.get("/audit/verify", role="auditor").json()["ok"] is True
    denied = tenant_a.get("/audit", role="auditor", params={"action": "control_evidence.review"}).json()["items"]
    assert [a["decision"] for a in denied].count("deny") == 1


def test_t15_expired_evidence_is_expired_not_pass(tenant_a):
    controls = setup(tenant_a)
    c, c2 = controls["SB-04"], controls["SB-05"]
    ev = evidence(tenant_a)
    submit(tenant_a, c, ev)
    ob = next(o for o in tenant_a.get("/obligations").json()["items"] if o["obligation_ref"] == "SYN-CONTRACT-7")
    tenant_a.post(f"/obligations/{ob['id']}/review", {"applicability": "applicable", "rationale": "Synthetic contract applies.",
                                                      "reviewed_control_ids": [c["id"]]}, role="approver")
    assert status(tenant_a, c) == "pass" and tenant_a.get(f"/obligations/{ob['id']}").json()["status"] == "pass"
    # The same records evaluated after the validity period: expired, with no job having run.
    with tenant_a.conn() as conn:
        later = datetime(2099, 1, 1, tzinfo=UTC)
        assert svc.control_detail(conn, c["id"], later - timedelta(seconds=1))["status"] == "pass"
        assert svc.control_detail(conn, c["id"], later)["status"] == "expired"
        assert svc.obligation_detail(conn, ob["id"], later)["status"] == "expired"
        conn.execute(text("UPDATE evidence SET valid_until = now() - interval '1 minute' WHERE id = :i"), {"i": ev["id"]})
    d = tenant_a.get(f"/controls/{c['id']}").json()
    assert d["status"] == "expired" and d["evidence"][0]["expired"] is True
    assert tenant_a.get(f"/obligations/{ob['id']}").json()["status"] == "expired"
    assert tenant_a.get("/controls", params={"status": "expired"}).json()["items"][0]["id"] == c["id"]
    assert tenant_a.get("/controls", params={"status": "pass"}).json()["items"] == []
    assert tenant_a.get("/controls", params={"status": "bogus"}).status_code == 422
    # Evidence that was already out of date when it was accepted never reads as pass.
    submit(tenant_a, c2, evidence(tenant_a, "old restore test record", "2020-01-01T00:00:00Z"))
    assert status(tenant_a, c2) == "expired"
    # Fresh evidence restores the pass; a current failure outranks it.
    submit(tenant_a, c, evidence(tenant_a, "renewed retention check"))
    assert status(tenant_a, c) == "pass"
    submit(tenant_a, c, evidence(tenant_a, "retention gap found"), result="fail")
    assert status(tenant_a, c) == "fail"
    assert tenant_a.get("/compliance/summary").json()["controls"]["by_status"] == {
        "not_assessed": 4, "unknown": 0, "pass": 0, "fail": 1, "exception": 0, "expired": 1}


def test_t15_tampered_evidence_is_not_counted(tenant_a):
    controls = setup(tenant_a)
    c = controls["SB-03"]
    ev = evidence(tenant_a, "mfa configuration export")
    submit(tenant_a, c, ev)
    assert status(tenant_a, c) == "pass"
    with tenant_a.conn() as conn:
        path = Path(rows(conn, "SELECT content_path FROM evidence WHERE id = :i", i=ev["id"])[0]["content_path"])
    original = path.read_bytes()
    try:
        path.write_bytes(b"edited after acceptance")
        d = tenant_a.get(f"/controls/{c['id']}").json()
        assert d["status"] == "unknown" and d["evidence"][0]["integrity_ok"] is False
        # A link to altered content cannot be accepted in the first place.
        link = submit(tenant_a, controls["SB-01"], ev, accept=False)
        r = tenant_a.post(f"/control-evidence/{link['id']}/review", {"decision": "accept"}, role="approver")
        assert r.status_code == 409 and r.json()["outcome"] == "integrity_check_failed"
        path.unlink()
        assert status(tenant_a, c) == "unknown"
    finally:
        path.write_bytes(original)
    assert status(tenant_a, c) == "pass"


def test_exception_needs_second_person_and_expires(tenant_a):
    controls = setup(tenant_a)
    c = controls["SB-06"]
    soon = (datetime.now(UTC) + timedelta(days=30)).isoformat()
    for bad in ((datetime.now(UTC) - timedelta(days=1)).isoformat(), (datetime.now(UTC) + timedelta(days=800)).isoformat(),
                "2027-01-01T00:00:00"):
        assert tenant_a.post(f"/controls/{c['id']}/exceptions", {"reason": "Exercise postponed.", "expires_at": bad}).status_code == 422
    exc = tenant_a.post(f"/controls/{c['id']}/exceptions", {"reason": "Exercise postponed to next quarter.", "expires_at": soon},
                        role="tenant_admin")
    assert exc.status_code == 201 and status(tenant_a, c) == "not_assessed"        # a request changes nothing
    r = tenant_a.post(f"/control-exceptions/{exc.json()['id']}/review", {"decision": "accept"}, role="tenant_admin")
    assert r.status_code == 409 and r.json()["outcome"] == "self_review_refused"
    assert tenant_a.post(f"/control-exceptions/{exc.json()['id']}/review", {"decision": "accept"}, role="approver").status_code == 200
    d = tenant_a.get(f"/controls/{c['id']}").json()
    assert d["status"] == "exception" and d["exceptions"][0]["expired"] is False
    with tenant_a.conn() as conn:
        after = datetime.now(UTC) + timedelta(days=31)
        out = svc.control_detail(conn, c["id"], after)
        assert out["status"] == "not_assessed" and "exception has expired" in out["reason"]
    # The database refuses a self-approved review even if the application check were bypassed.
    with pytest.raises(Exception, match="check"), tenant_a.conn() as conn:
        conn.execute(text("UPDATE control_exceptions SET reviewed_by = submitted_by"))


def test_catalog_import_is_versioned_and_idempotent(tenant_a):
    first = tenant_a.post("/imports/compliance", CATALOG).json()
    assert first["controls"]["created"] == 6 and first["obligations"]["created"] == 3 and first["mappings_created"] == 7
    again = tenant_a.post("/imports/compliance", CATALOG).json()
    assert again["controls"] == {"created": 0, "unchanged": 6, "conflict": 0} and again["mappings_created"] == 0
    changed = json.loads(json.dumps(CATALOG))
    changed["controls"][0]["title"] = "Quietly reworded"
    changed["obligations"][0]["requires"].append("SB-99")
    changed["obligations"][1]["scope"] = "Quietly widened"
    r = tenant_a.post("/imports/compliance", changed).json()
    assert r["controls"]["conflict"] == 1 and r["obligations"]["conflict"] == 1 and len(r["problems"]) == 3
    titles = {c["title"] for c in tenant_a.get("/controls").json()["items"]}
    assert "Quietly reworded" not in titles and len(titles) == 6
    # A new version is a new record next to the old one.
    v2 = {**changed, "framework_version": "0.2", "obligations": []}
    assert tenant_a.post("/imports/compliance", v2).json()["controls"]["created"] == 6
    assert len(tenant_a.get("/controls").json()["items"]) == 12
    assert len(tenant_a.get("/controls", params={"framework": "ACIP Synthetic Baseline"}).json()["items"]) == 12
    assert tenant_a.post("/imports/compliance", CATALOG, role="viewer").status_code == 403
    assert tenant_a.post("/imports/compliance", {**CATALOG, "controls": [{"control_ref": "X", "title": "t", "source_url": "file:///etc/passwd"}]}).status_code == 422


@pytest.mark.security
def test_compliance_is_tenant_isolated_and_export_verifies(tenant_a, tenant_b):
    ca, cb = setup(tenant_a), setup(tenant_b)
    ev_a = evidence(tenant_a, f"evidence of {tenant_a.slug}")
    link = submit(tenant_a, ca["SB-01"], ev_a)
    submit(tenant_b, cb["SB-01"], evidence(tenant_b, f"evidence of {tenant_b.slug}"))
    ob_a = tenant_a.get("/obligations").json()["items"][0]
    exc = tenant_a.post(f"/controls/{ca['SB-02']['id']}/exceptions", {
        "reason": "Isolation test exception.", "expires_at": (datetime.now(UTC) + timedelta(days=5)).isoformat()}).json()
    for path in (f"/controls/{ca['SB-01']['id']}", f"/obligations/{ob_a['id']}"):
        assert tenant_a.get(path).status_code == 200 and tenant_b.get(path).status_code == 404
    ok = {"decision": "accept"}
    assert tenant_b.post(f"/control-evidence/{link['id']}/review", ok, role="approver").status_code == 404
    assert tenant_b.post(f"/control-exceptions/{exc['id']}/review", ok, role="approver").status_code == 404
    assert tenant_b.post(f"/obligations/{ob_a['id']}/review", {"applicability": "not_applicable", "rationale": "cross tenant attempt"},
                         role="approver").status_code == 404
    # Another tenant's evidence cannot be attached to my control, nor mine to theirs.
    assert tenant_b.post(f"/controls/{cb['SB-02']['id']}/evidence", {"evidence_id": ev_a["id"], "result": "pass"}).status_code == 404
    assert tenant_b.post(f"/controls/{ca['SB-02']['id']}/evidence", {"evidence_id": ev_a["id"], "result": "pass"}).status_code == 404
    assert tenant_a.id not in tenant_b.get("/controls").text + tenant_b.get("/obligations").text
    with tenant_b.conn() as conn:
        for table in ("controls", "obligations", "obligation_controls", "control_evidence", "control_exceptions", "control_assets"):
            assert all(str(r["tenant_id"]) == tenant_b.id for r in rows(conn, f"SELECT tenant_id FROM {table}")), table
    # Export: verifies, carries the accepted artifact, and nothing of the other tenant.
    exp = tenant_a.post("/exports/compliance", role="auditor")
    assert exp.status_code == 201 and exp.json()["manifest"]["kind"] == "compliance"
    dl = tenant_a.get(f"/exports/{exp.json()['id']}/download", role="auditor")
    res = verify_bundle(dl.content, DEV_EXPORT_KEY)
    assert res["ok"] and res["signature_checked"] and res["files"] == 5 and res["tenant_id"] == tenant_a.id
    z = zipfile.ZipFile(io.BytesIO(dl.content))
    everything = b"".join(z.read(n) for n in z.namelist()).decode()
    assert f"evidence of {tenant_a.slug}" in everything and "not a certification" in everything
    assert tenant_b.id not in everything and tenant_b.slug not in everything
    exported = {c["control_ref"]: c["status"] for c in json.loads(z.read("controls.json"))}
    assert exported["SB-01"] == "pass" and exported["SB-03"] == "not_assessed"
    assert tenant_b.get(f"/exports/{exp.json()['id']}/download").status_code == 404
    assert tenant_a.post("/exports/compliance", role="viewer").status_code == 403


def test_reviewed_compliance_relationships_are_projected(tenant_a):
    controls = setup(tenant_a)
    c = controls["SB-05"]
    ev = evidence(tenant_a, "restore test record")
    submit(tenant_a, c, ev)
    submit(tenant_a, controls["SB-06"], evidence(tenant_a, "exercise found gaps"), result="fail")
    submit(tenant_a, controls["SB-04"], evidence(tenant_a, "not yet reviewed"), accept=False)
    ob = next(o for o in tenant_a.get("/obligations").json()["items"] if o["obligation_ref"] == "SYN-FRAMEWORK-A")
    tenant_a.post(f"/obligations/{ob['id']}/review", {"applicability": "applicable", "rationale": "Adopted voluntarily.",
                                                      "reviewed_control_ids": [c["id"]]}, role="approver")
    tenant_a.drain()
    g = tenant_a.get("/graph/neighborhood", params={"node_key": f"Control:{c['id']}", "hops": 1}).json()
    edges = {(e["src_key"].split(":")[0], e["rel"], e["dst_key"].split(":")[0]) for e in g["edges"]}
    assert edges == {("Obligation", "REQUIRES", "Control"), ("Evidence", "SUPPORTS", "Control")}
    labels = [n["label"] for n in tenant_a.get("/graph/nodes", params={"label": "Evidence"}).json()["items"]]
    assert len(labels) == 2                                             # the unreviewed item is not projected
    g = tenant_a.get("/graph/neighborhood", params={"node_key": f"Control:{controls['SB-06']['id']}", "hops": 1}).json()
    assert [e["rel"] for e in g["edges"]] == ["CONTRADICTS"]            # its mapping is still a draft
    assert tenant_a.get("/graph/reconcile").json()["consistent"] is True


def test_control_gap_counts_only_assessed_controls():
    assert control_gap([])["control_gap"] is None
    assert control_gap(["not_assessed", "unknown", "expired"])["control_gap"] is None      # nothing known: no value
    assert control_gap(["pass", "not_assessed"])["control_gap"] == 0.0
    assert control_gap(["pass", "fail", "expired"])["control_gap"] == 0.5
    assert control_gap(["exception", "pass", "pass", "pass"])["control_gap"] == 0.25        # accepted, not closed
    assert control_gap(["fail"])["control_gap"] == 1.0


def test_reviewed_control_status_feeds_the_risk_score(tenant_a, tenant_b):
    tenant_a.seed()
    tenant_b.seed(events=False)
    controls = setup(tenant_a)

    def assessment():
        tenant_a.drain()
        return tenant_a.get("/risk/assessments").json()["items"][0]
    base = assessment()
    asset = base["asset_id"]
    assert base["inputs"]["missing_inputs"] == ["control_gap"] and base["coverage"] == 0.85
    # Scoping unassessed controls to the asset supplies nothing: the input stays missing, not zero.
    for ref in ("SB-02", "SB-03"):
        r = tenant_a.post(f"/controls/{controls[ref]['id']}/assets", {"asset_ids": [asset]})
        assert r.status_code == 200 and [a["id"] for a in r.json()["assets"]] == [asset]
    a = assessment()
    assert a["inputs"]["control_gap"] is None and a["score"] == base["score"] and a["control_gap_stale"] is False
    # One control met: gap 0, full coverage, lower priority.
    ev = evidence(tenant_a, "kev findings tracked")
    submit(tenant_a, controls["SB-02"], ev)
    met = assessment()
    assert met["inputs"]["control_gap"] == 0.0 and met["coverage"] == 1.0 and met["inputs"]["missing_inputs"] == []
    assert met["inputs"]["control_gap_source"] == "reviewed_controls" and met["score"] < base["score"]
    assert met["inputs"]["control_gap_controls"] == ["SB-02=pass", "SB-03=not_assessed"]
    # A second control fails: half of the assessed controls are unmet, priority goes up.
    submit(tenant_a, controls["SB-03"], evidence(tenant_a, "mfa missing on admin accounts"), result="fail")
    half = assessment()
    assert half["inputs"]["control_gap"] == 0.5 and half["score"] > met["score"]
    assert "1 of 2 assessed control(s) on this asset are not met" in half["explanation"]
    # When the passing evidence expires the stored score is flagged, and reading it queues a recomputation.
    with tenant_a.conn() as conn:
        conn.execute(text("UPDATE evidence SET valid_until = now() - interval '1 minute' WHERE id = :i"), {"i": ev["id"]})
        conn.execute(text("""UPDATE risk_assessments SET inputs = jsonb_set(inputs, '{control_gap_valid_until}',
                             to_jsonb(now() - interval '1 minute'))"""))
    assert tenant_a.get("/risk/assessments").json()["items"][0]["control_gap_stale"] is True
    after = assessment()
    assert after["control_gap_stale"] is False and after["inputs"]["control_gap"] == 1.0   # only the failure is left
    assert after["inputs"]["control_gap_controls"] == ["SB-02=expired", "SB-03=fail"]
    # Removing the scope removes the input again. Other tenants' assets cannot be scoped.
    for ref in ("SB-02", "SB-03"):
        tenant_a.post(f"/controls/{controls[ref]['id']}/assets", {"asset_ids": []})
    assert assessment()["inputs"]["control_gap"] is None
    other = tenant_b.get("/assets").json()["items"][0]["id"]
    assert tenant_a.post(f"/controls/{controls['SB-02']['id']}/assets", {"asset_ids": [other]}).status_code == 404
    assert tenant_a.post(f"/controls/{controls['SB-02']['id']}/assets", {"asset_ids": [asset]}, role="viewer").status_code == 403
    assert tenant_b.post(f"/controls/{controls['SB-02']['id']}/assets", {"asset_ids": [other]}).status_code == 404
    tenant_a.post(f"/controls/{controls['SB-02']['id']}/assets", {"asset_ids": [asset]})
    tenant_a.drain()
    g = tenant_a.get("/graph/neighborhood", params={"node_key": f"Control:{controls['SB-02']['id']}", "hops": 1}).json()
    assert ("APPLIES_TO", f"Asset:{asset}") in {(e["rel"], e["dst_key"]) for e in g["edges"]}


def test_a_value_the_derivation_does_not_know_is_never_read_as_a_pass():
    from datetime import UTC, datetime, timedelta

    from packages.compliance import status as S
    now = datetime(2026, 12, 22, tzinfo=UTC)
    link = {"review_status": "accepted", "integrity_ok": True, "valid_until": now + timedelta(days=30), "result": "pass"}
    assert S.control_status([link], [], now)["status"] == "pass"
    assert S.control_status([{**link, "result": "partial"}], [], now)["status"] == "unknown"
    assert S.control_status([link, {**link, "result": "partial"}], [], now)["status"] == "unknown"
    assert S.control_status([{**link, "result": "partial"}, {**link, "result": "fail"}], [], now)["status"] == "fail"
    assert S.obligation_status("applicable", ["pass"], 0)["status"] == "pass"
    assert S.obligation_status("weird", ["pass"], 0)["status"] == "unknown"
    assert S.obligation_status("applicable", ["pass", "a-new-status"], 0)["status"] == "unknown"


def test_a_validity_date_without_a_time_zone_is_refused(tenant_a):
    body = {"content_text": "synthetic evidence", "classification": "synthetic"}
    assert tenant_a.post("/evidence", {**body, "valid_until": "2099-01-01T00:00:00"}).status_code == 422
    assert tenant_a.post("/evidence", {**body, "valid_until": "2099-01-01T00:00:00+02:00"}).status_code == 201
