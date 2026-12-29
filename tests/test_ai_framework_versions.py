"""Versions of the ATLAS identifier list from operator-supplied files: reader, quarantine, use, going back, comparison.

The framework tables are shared and outlive a test, so every version stored here belongs to a framework name made for
the test and is removed at the end. The files are built from the bundled public list; changed copies are test material."""
import json
import uuid
from pathlib import Path

import pytest
import yaml
from sqlalchemy import text

from packages.aigov import frameworks, fwversions
from scripts import framework_import

BUNDLED = json.loads((Path(__file__).resolve().parents[1] / "fixtures/public/atlas/atlas_identifiers.json").read_text())


def atlas_file(version="5.6.0", drop=(), rename=None, extra_mitigation_of=None, note=True) -> bytes:
    """A file in the publisher's layout, with description text that must never be kept."""
    rename = rename or {}
    techs = [{"id": t["id"], "name": rename.get(t["id"], t["name"]), "description": "TEXT-NOT-TO-KEEP", "object-type": "technique",
              **({"specializes": t["specializes"]} if t["specializes"] else {"tactics": t["tactics"]})}
             for t in BUNDLED["techniques"] if t["id"] not in drop and t["specializes"] not in drop]
    doc = {"id": "ATLAS", "name": "test copy", "version": version, "case-studies": [{"id": "AML.CS0000", "name": "x", "summary": "TEXT-NOT-TO-KEEP"}],
           "matrices": [{"id": "ATLAS", "tactics": [{"id": t["id"], "name": t["name"], "description": "TEXT-NOT-TO-KEEP"} for t in BUNDLED["tactics"]],
                         "techniques": techs,
                         "mitigations": [{"id": "AML.M0000", "name": "Limit Public Release of Information", "description": "TEXT-NOT-TO-KEEP",
                                          "techniques": [{"id": extra_mitigation_of or "AML.T0000", "use": "TEXT-NOT-TO-KEEP"}]}]}]}
    return (b"# test copy, not the publisher's file\n---\n" if note else b"") + yaml.safe_dump(doc, sort_keys=False).encode()


@pytest.fixture
def fw(tenant_a):
    name = f"test-atlas-{uuid.uuid4().hex[:10]}"
    yield name
    with tenant_a.admin.begin() as c:                                    # shared tables: leave nothing of the test behind
        c.execute(text("DELETE FROM framework_activations WHERE framework = :f"), {"f": name})
        c.execute(text("DELETE FROM framework_versions WHERE framework = :f"), {"f": name})


def test_the_reader_keeps_identifiers_names_and_relations_only_and_names_every_problem():
    p = fwversions.parse_atlas(atlas_file())
    assert p["version"] == "5.6.0" and p["problems"] == [] and p["counts"] == {"tactic": 16, "technique": 101, "sub-technique": 69, "mitigation": 1}
    assert "TEXT-NOT-TO-KEEP" not in json.dumps(p) and all(set(r) == {"id", "kind", "name", "parent", "related"} for r in p["records"])
    # The same list the bundled file holds, so a stored version and the bundled one cannot disagree about this release.
    mine = {r["id"]: (r["name"], r["parent"], r["related"]) for r in p["records"] if r["kind"] != "mitigation"}
    theirs = ({t["id"]: (t["name"], None, []) for t in BUNDLED["tactics"]}
              | {t["id"]: (t["name"], t["specializes"], sorted(t["tactics"])) for t in BUNDLED["techniques"]})
    assert mine == theirs
    assert fwversions.parse_atlas(atlas_file()) == p                                           # deterministic
    # A relation that points outside the file, a repeated identifier and an unknown identifier shape are named.
    bad = fwversions.parse_atlas(atlas_file(extra_mitigation_of="AML.T9999"))
    assert bad["problems"] == ["AML.M0000 names 'AML.T9999', which is not a record of the expected kind in this file"]
    orphan = fwversions.parse_atlas(atlas_file(drop=("AML.T0000",)))
    assert orphan["problems"] and all("AML.T0000" in x for x in orphan["problems"])            # the mitigation still names the dropped technique
    doc = yaml.safe_load(atlas_file())
    doc["matrices"][0]["techniques"] += [{"id": "AML.T0001", "name": "again", "tactics": []}, {"id": "T1059", "name": "not an ATLAS id", "tactics": []}]
    odd = fwversions.parse_atlas(yaml.safe_dump(doc).encode())
    assert "identifier appears twice: AML.T0001" in odd["problems"] and any("does not recognise" in x for x in odd["problems"])
    for junk in (b"\x00\x01", b"[1, 2]", b"version: 1\n", b"a: [unclosed", b"!!python/object/apply:os.system ['true']"):
        with pytest.raises(fwversions.FrameworkFileError):
            fwversions.parse_atlas(junk)


def test_a_version_is_stored_once_quarantined_when_wrong_and_put_in_use_only_by_an_explicit_step(tenant_a, fw):
    with tenant_a.app.begin() as c:
        first = fwversions.store(c, fw, atlas_file(), "test operator")
        assert (first["status"], first["state"], first["record_count"]) == ("stored", "available", 187)
        assert fwversions.in_use(c, fw) is None                                               # storing never puts a version in use
        assert fwversions.store(c, fw, atlas_file(), "someone else")["status"] == "already_held"
        bad = fwversions.store(c, fw, atlas_file(version="9.9.9-test", extra_mitigation_of="AML.T9999"), "test operator")
        assert bad["state"] == "quarantined" and bad["problems"]
        with pytest.raises(fwversions.FrameworkFileError):
            fwversions.activate(c, fw, str(bad["id"]), "test operator", "should be refused")
        with pytest.raises(LookupError):
            fwversions.activate(c, "test-atlas-other", str(first["id"]), "test operator", "wrong framework")
        # A later version that lacks a linked technique and renames another.
        second = fwversions.store(c, fw, atlas_file(version="9.9.8-test", drop=("AML.T0053",), rename={"AML.T0010": "Renamed for the test"}), "test operator")
        assert second["state"] == "available"
        assert fwversions.activate(c, fw, str(first["id"]), "test operator", "first use")["version"] == "5.6.0"
        assert fwversions.activate(c, fw, str(second["id"]), "test operator", "newer file")["version"] == "9.9.8-test"
        back = fwversions.activate(c, fw, str(first["id"]), "test operator", "going back: a linked technique is missing")
        assert back["version"] == "5.6.0"
        v = fwversions.versions(c, fw)
        assert [a["version"] for a in v["activations"]] == ["5.6.0", "9.9.8-test", "5.6.0"] and len(v["items"]) == 3
        assert [i["version"] for i in v["items"] if i["in_use"]] == ["5.6.0"]
        d = fwversions.compare(c, fw, str(first["id"]), str(second["id"]), {"AML.T0053": ["AI-02"], "AML.T0010": ["AI-06"]})
        assert [x["id"] for x in d["removed"]] == ["AML.T0053"] and d["added"] == []
        assert d["renamed"] == [{"id": "AML.T0010", "from": "AI Supply Chain Compromise", "to": "Renamed for the test"}]
        assert d["links_affected"] == [{"item": "AML.T0053", "rules": ["AI-02"], "effect": "removed in the other version"},
                                       {"item": "AML.T0010", "rules": ["AI-06"], "effect": "renamed in the other version"}]
        recs = fwversions.records(c, str(second["id"]))
    # The application role cannot rewrite or remove what is stored.
    for sql in ("UPDATE framework_versions SET state = 'available' WHERE framework = :f", "DELETE FROM framework_activations WHERE framework = :f",
                "DELETE FROM framework_version_records WHERE version_id IN (SELECT id FROM framework_versions WHERE framework = :f)"):
        with pytest.raises(Exception, match="permission denied"), tenant_a.app.begin() as c:
            c.execute(text(sql), {"f": fw})
    # The catalog with that version in use: the link to the missing technique is flagged, not dropped or re-pointed.
    cat = frameworks.catalog(None, {"version": {**second, "activated_at": second["imported_at"], "activated_by": "test operator"}, "records": recs})
    atlas = next(f for f in cat["frameworks"] if f["id"] == "mitre-atlas")
    assert atlas["version"] == "9.9.8-test" and atlas["list_source"]["kind"] == "stored_version" and len(atlas["items"]) == 185
    assert [m["id"] for m in atlas["mitigations"]] == ["AML.M0000"]
    by = {(x["rule"], x["item"]): x for x in cat["links"]}
    assert by[("AI-02", "AML.T0053")]["status"] == "not_in_version_in_use" and by[("AI-02", "AML.T0053")]["item_title"]
    assert by[("AI-06", "AML.T0010")]["item_title"] == "Renamed for the test" and by[("AI-06", "AML.T0010")]["status"] == "proposed"
    assert cat["links_not_in_version_in_use"] == 1 and len(cat["links"]) == len(frameworks.catalog()["links"])
    assert next(f for f in frameworks.catalog()["frameworks"] if f["id"] == "mitre-atlas")["list_source"] == {"kind": "bundled"}


def test_the_routes_are_read_only_and_the_script_stores_lists_and_puts_in_use(tenant_a, tenant_b, fw, monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(fwversions, "ATLAS", fw)                                              # the routes read the test's framework name
    empty = tenant_a.get("/ai/frameworks/versions").json()
    assert empty["items"] == [] and empty["in_use"] is None and empty["bundled_version"] == "5.6.0"
    a, b = tmp_path / "a.yaml", tmp_path / "b.yaml"
    a.write_bytes(atlas_file())
    b.write_bytes(atlas_file(version="9.9.8-test", drop=("AML.T0053",)))
    assert framework_import.main(["--framework", fw, "--file", str(a), "--by", "test operator"]) == 0
    assert framework_import.main(["--framework", fw, "--file", str(b), "--by", "test operator"]) == 0
    (tmp_path / "junk.yaml").write_bytes(b"[1]")
    assert framework_import.main(["--framework", fw, "--file", str(tmp_path / "junk.yaml")]) == 1
    capsys.readouterr()
    assert framework_import.main(["--framework", fw, "--list"]) == 0
    listed = json.loads(capsys.readouterr().out)
    ids = {i["version"]: i["id"] for i in listed["items"]}
    assert set(ids) == {"5.6.0", "9.9.8-test"} and listed["in_use"] is None
    assert tenant_a.get("/ai/frameworks").json()["frameworks"][4]["list_source"] == {"kind": "bundled"}
    assert framework_import.main(["--framework", fw, "--use", ids["9.9.8-test"], "--reason", "test: newer file", "--by", "test operator"]) == 0
    seen = tenant_b.get("/ai/frameworks/versions").json()                                      # reference data: the same for every tenant
    assert seen["in_use"]["version"] == "9.9.8-test" and seen["in_use"]["activation_reason"] == "test: newer file"
    cat = tenant_a.get("/ai/frameworks").json()
    assert cat["links_not_in_version_in_use"] == 1 and cat["frameworks"][4]["version"] == "9.9.8-test"
    cmp = tenant_a.get(f"/ai/frameworks/versions/compare?base={ids['5.6.0']}&other={ids['9.9.8-test']}").json()
    assert [x["id"] for x in cmp["removed"]] == ["AML.T0053"] and cmp["links_affected"][0]["rules"] == ["AI-02"]
    assert tenant_a.get(f"/ai/frameworks/versions/compare?base={ids['5.6.0']}&other={uuid.uuid4()}").status_code == 404
    assert tenant_a.get("/ai/frameworks/versions/compare?base=x&other=y").status_code == 422
    for path in ("/ai/frameworks/versions", f"/ai/frameworks/versions/{ids['5.6.0']}/use"):    # no request stores a version or puts one in use
        assert tenant_a.post(path, {}, role="tenant_admin").status_code in (404, 405)
    # The registry still shows the link with its state; nothing was dropped from a category's references.
    refs = [r for c in tenant_a.get("/ai/coverage/domains").json()["categories"] for r in c["framework_references"] if r["item"] == "AML.T0053"]
    assert refs and all(r["status"] == "not_in_version_in_use" for r in refs)
