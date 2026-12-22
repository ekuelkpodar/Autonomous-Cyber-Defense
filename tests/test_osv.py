"""OSV-schema advisories matched by package URL (capability 066): unit, contract and end-to-end."""
import json
import uuid
import zipfile

import pytest

from packages.connectors.base import RecordRejected
from packages.connectors.feeds import FEED_IDS, NvdConnector, get_connector, sync_feed
from packages.connectors.ingest import match_findings
from packages.connectors.osv import (
    FIXTURE_PREFIX,
    OsvConnector,
    OsvFileError,
    affected_from_osv,
    import_path,
    normalize_osv,
    package_key,
)
from packages.connectors.sbom import purl_base
from packages.core.db import one, rows, scalar
from packages.detection.matching import component_keys, match_component


def osv(vid, name, events, ecosystem="npm", versions=None, **extra):
    return {"id": vid, "modified": extra.pop("modified", "2026-01-01T00:00:00Z"), "summary": "test record",
            "affected": [{"package": {"ecosystem": ecosystem, "name": name},
                          "ranges": [{"type": "SEMVER", "events": events}], "versions": versions or []}], **extra}


def comp(purl, version, **extra):
    return {"name": "x", "purl": purl, "component_version": version, **extra}


def test_package_url_key_ignores_version_qualifiers_and_case():
    assert purl_base("pkg:npm/%40Scope/Name@1.2.3?arch=x#sub") == "pkg:npm/@scope/name"
    assert purl_base("pkg:pypi/Acip_Test.Pkg@1") == "pkg:pypi/acip-test-pkg"
    assert purl_base("pkg:maven/org.x/art@1") == "pkg:maven/org.x/art"
    assert purl_base("npm:x@1") is None and purl_base(None) is None and purl_base("") is None
    assert package_key({"ecosystem": "Maven", "name": "org.x:art"}) == "pkg:maven/org.x/art"
    assert package_key({"ecosystem": "PyPI", "name": "Acip_Test.Pkg"}) == "pkg:pypi/acip-test-pkg"
    assert package_key({"ecosystem": "npm", "name": "x", "purl": "pkg:npm/%40s/y"}) == "pkg:npm/@s/y"   # a given purl wins
    assert package_key({"ecosystem": "Debian:12", "name": "x"}) is None    # not derivable: no entry rather than a guess
    assert package_key({"ecosystem": "npm"}) is None and package_key("npm/x") is None


def test_events_become_intervals():
    rec = osv("TEST-1", "acip-test-a", [{"introduced": "0"}, {"fixed": "1.2.0"}, {"introduced": "2.0.0"}, {"last_affected": "2.3.1"},
                                        {"introduced": "3.0.0"}], versions=["1.0.0", " 1.1.0 ", ""])
    rec["affected"][0]["ranges"].append({"type": "GIT", "events": [{"introduced": "0"}]})
    got = [{k: v for k, v in e.items() if k not in ("purl", "product", "ecosystem", "range_type")} for e in affected_from_osv(rec)]
    assert got == [{"version_end_excluding": "1.2.0"}, {"version_start_including": "2.0.0", "version_end_including": "2.3.1"},
                   {"version_start_including": "3.0.0"}, {"versions": ["1.0.0", "1.1.0"]}]
    every = affected_from_osv(osv("TEST-2", "acip-test-a", [{"introduced": "0"}]))
    assert every[0]["all_versions"] is True and every[0]["purl"] == every[0]["product"] == "pkg:npm/acip-test-a"
    assert affected_from_osv(osv("TEST-3", "acip-test-a", [{"introduced": "0"}], ecosystem="Unknown")) == []
    for bad in ([{"introduced": "0", "fixed": "1"}], [{"introduced": ""}], [{"sometime": "1"}], [{"fixed": 3}]):
        with pytest.raises(RecordRejected):
            affected_from_osv(osv("TEST-4", "acip-test-a", bad))


@pytest.mark.parametrize("version,expected", [
    ("1.1.9", ("open", "purl+semver_range")), ("1.2.0", None), ("1.5.0", None),
    ("2.3.1", ("open", "purl+semver_range")), ("2.3.2", None), ("3.4.0", ("open", "purl+semver_range")),
    ("1.2.0-rc1", ("open", "purl+semver_range")),                    # a pre-release of the fixed version is still affected
    ("2.0.0-rc1", None),                                             # and one of the introducing version is not yet
    ("v3.0.0+build7", ("open", "purl+semver_range")),
    ("0.9.0_custom", ("open", "purl+listed_version")),               # an exact listed string is decidable as it stands
    ("1.x", ("candidate", "purl, version_unparseable")),
    (None, ("candidate", "purl, version_unparseable")),
])
def test_matching_by_package_url(version, expected):
    adv = {"affected": affected_from_osv(osv(
        "TEST-1", "acip-test-a", [{"introduced": "0"}, {"fixed": "1.2.0"}, {"introduced": "2.0.0"}, {"last_affected": "2.3.1"},
                                  {"introduced": "3.0.0"}], versions=["0.9.0_custom"]))}
    m = match_component(comp(f"pkg:npm/acip-test-a@{version or '1'}", version), adv)
    assert (m and (m["status"], m["match_basis"])) == expected


def test_package_url_identity_is_exact():
    adv = {"affected": affected_from_osv(osv("TEST-1", "acip-test-a", [{"introduced": "0"}]))}
    assert match_component(comp("pkg:npm/acip-test-a@1.0.0", "1.0.0"), adv)["match_basis"] == "purl+all_versions"
    assert match_component(comp("pkg:npm/ACIP-Test-A@1.0.0?x=y", "1.0.0"), adv)["status"] == "open"
    assert match_component(comp("pkg:pypi/acip-test-a@1.0.0", "1.0.0"), adv) is None        # same name, other ecosystem
    assert match_component(comp("pkg:npm/%40scope/acip-test-a@1.0.0", "1.0.0"), adv) is None
    # Without a package URL there is nothing to compare, even when the name is the same.
    assert match_component({"name": "acip-test-a", "component_version": "1.0.0"}, adv) is None
    assert match_component({"name": "pkg:npm/acip-test-a", "product": "pkg:npm/acip-test-a", "component_version": "1.0.0"}, adv) is None
    assert "pkg:npm/acip-test-a" in component_keys(comp("pkg:npm/acip-test-a@1.0.0", "1.0.0"))
    # A list of versions alone says nothing about a version that is not on it.
    listed = {"affected": affected_from_osv(osv("TEST-2", "acip-test-a", [], versions=["1.0.0"]))}
    assert match_component(comp("pkg:npm/acip-test-a@1.0.1", "1.0.1"), listed) is None
    assert match_component(comp("pkg:npm/acip-test-a@weird", "weird"), listed) is None


def test_bundled_fixture_is_synthetic_and_says_so():
    c = OsvConnector()
    doc = c.doc()
    assert c.spec.data_classification == "synthetic" and c.spec.integration_status == "fixture-only" and not c.spec.allowed_hosts
    assert doc["classification"] == "synthetic" and "SYNTHETIC" in doc["note"] and "NOT data from osv.dev" in doc["note"]
    recs = [c.normalize(r) for r in c.fetch(None, 100)[0]]
    assert len(recs) == 3 and all(r["external_id"].startswith(FIXTURE_PREFIX) and r["namespace"] == "synthetic" for r in recs)
    assert all(r["title"].startswith("SYNTHETIC") for r in recs)
    assert all("acip-fixture" in e["purl"] or "acip.fixture" in e["purl"] for r in recs for e in r["affected"])
    assert recs[0]["cvss_vector"].startswith("CVSS:3.1/") and recs[0]["cvss_source"] == "osv" and "cvss_score" not in recs[0]
    assert [e.get("all_versions") for e in recs[2]["affected"]] == [True]            # the GIT range is not used
    # The bundled connector refuses anything that is not a fixture id, and an import refuses fixture ids.
    with pytest.raises(RecordRejected):
        c.normalize(osv("GHSA-aaaa-bbbb-cccc", "acip-test-a", [{"introduced": "0"}]))
    with pytest.raises(RecordRejected):
        normalize_osv(osv("FIXTURE-OSV-9999", "acip-test-a", [{"introduced": "0"}]), synthetic=False)
    for bad in ({"id": "no spaces allowed"}, {"summary": "no id"}, [], {"id": "TEST-1", "modified": "yesterday"},
                {"id": "TEST-1", "affected": {}}, {"id": "TEST-1", "details": "a\x00b"}):
        with pytest.raises(RecordRejected):
            normalize_osv(bad, synthetic=False)
    assert "osv" in FEED_IDS and isinstance(get_connector("osv"), OsvConnector)


def test_sbom_component_matches_fixture_by_package_url_end_to_end(tenant_a, tenant_b):
    """A component with only a package URL (no CPE, no vendor) gets a confirmed finding."""
    tenant_a.seed(events=False)
    tenant_b.seed(events=False)
    with tenant_a.conn() as c:
        assert sync_feed(c, tenant_a.id, get_connector("osv"))["status"] in ("loaded", "unchanged")
    sbom = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": [
        {"type": "library", "group": "@acip-fixture", "name": "demo-parser", "version": "2.3.0", "purl": "pkg:npm/%40acip-fixture/demo-parser@2.3.0"},
        {"type": "library", "name": "acip-fixture-demo-client", "version": "2.0.0rc1", "purl": "pkg:pypi/Acip_Fixture.Demo-Client@2.0.0rc1"},
        {"type": "library", "name": "acip-fixture-demo-client", "version": "1.5.0", "purl": "pkg:pypi/acip-fixture-demo-client@1.5.0"},
        {"type": "library", "group": "org.acip.fixture", "name": "demo-codec", "version": "7.0.0-beta", "purl": "pkg:maven/org.acip.fixture/demo-codec@7.0.0-beta"}]}
    r = tenant_a.client.post("/api/v1/imports/sbom?asset=demo-web-01", headers=tenant_a.h("analyst"), content=json.dumps(sbom))
    assert r.status_code == 201 and r.json()["accepted"] == 4, r.text
    tenant_a.drain()
    got = {(f["vulnerability"], f["status"], f["match_basis"]) for f in tenant_a.get("/findings").json()["items"]
           if f["vulnerability"].startswith(FIXTURE_PREFIX)}
    assert got == {("FIXTURE-OSV-0001", "open", "purl+semver_range"),
                   ("FIXTURE-OSV-0002", "open", "purl+listed_version"),            # 1.5.0 is outside both ranges: no finding
                   ("FIXTURE-OSV-0003", "open", "purl+all_versions")}, got
    feed = next(f for f in tenant_a.get("/connectors").json()["feeds"] if f["connector_id"] == "osv")
    assert feed["data_classification"] == "synthetic" and feed["integration_status"] == "fixture-only" and feed["mode"] == "offline-snapshot"
    assert feed["freshness"] == "static_fixture" and feed["dataset"]["record_count"] == 3
    vuln = next(n for n in tenant_a.get("/graph/nodes", params={"label": "Vulnerability"}).json()["items"]
                if n["props"]["name"] == "FIXTURE-OSV-0001")
    assert vuln["data_label"] == "synthetic" and vuln["props"]["source"] == "osv"
    assert not [f for f in tenant_b.get("/findings").json()["items"] if "purl" in f["match_basis"]]     # the other tenant has no such component
    assert tenant_a.post("/connectors/osv/sync", role="tenant_admin").json()["status"] == "unchanged"


def test_import_from_disk_owns_its_rows_and_follows_corrections(tenant_a, tmp_path):
    tag = uuid.uuid4().hex[:10]
    name, vid, cve = f"acip-test-{tag}", f"TEST-{tag}", f"CVE-2098-{uuid.uuid4().int % 10**8:08d}"
    tenant_a.post("/imports/assets", {"assets": [{"external_id": "h1", "name": "h1", "asset_type": "server"}], "components": [
        {"asset": "h1", "name": name, "version": "3.2.0", "purl": f"pkg:npm/{name}@3.2.0"}]})

    def status():
        with tenant_a.conn() as c:
            return (one(c, "SELECT status FROM vulnerability_findings") or {}).get("status")

    def load(filename, records, **kw):
        path = tmp_path / filename
        path.write_text(json.dumps(records))
        with tenant_a.conn() as c:
            return import_path(c, path, **kw), match_findings(c, tenant_a.id)

    rep, counts = load("a.json", {"vulns": [osv(vid, name, [{"introduced": "0"}, {"fixed": "4.0.0"}]),
                                             osv("FIXTURE-OSV-0001", name, [{"introduced": "0"}]), {"id": "bad id"}]})
    assert (rep["status"], rep["records"], rep["upserted"]) == ("loaded", 1, 1) and sum(rep["rejected"].values()) == 2
    assert counts == {"open": 1, "candidate": 0, "resolved": 0} and status() == "open"
    with tenant_a.conn() as c:
        row = one(c, "SELECT namespace, title, cvss_score FROM vulnerabilities WHERE external_id = :e", e=vid)
        assert row == {"namespace": "public", "title": "test record", "cvss_score": None}
        assert import_path(c, tmp_path / "a.json")["status"] == "unchanged"
    # A corrected record narrows the range: the finding closes. An older copy does not bring it back.
    _, counts = load("b.json", [osv(vid, name, [{"introduced": "0"}, {"fixed": "3.0.0"}], modified="2026-02-01T00:00:00Z")])
    assert counts["resolved"] == 1 and status() == "resolved"
    rep, _ = load("a.json", {"vulns": [osv(vid, name, [{"introduced": "0"}, {"fixed": "4.0.0"}])]}, force=True)
    assert rep["upserted"] == 0 and status() == "resolved"
    # A withdrawn record keeps its row but affects nothing.
    load("c.json", osv(vid, name, [{"introduced": "0"}], modified="2026-03-01T00:00:00Z"))
    assert status() == "open"
    load("d.json", osv(vid, name, [{"introduced": "0"}], modified="2026-04-01T00:00:00Z", withdrawn="2026-04-01T00:00:00Z"))
    assert status() == "resolved"
    # A record published under an id another source already holds is left to that source.
    nvd_doc = json.dumps({"timestamp": "2026-01-01T00:00:00.000", "vulnerabilities": [{"cve": {
        "id": cve, "lastModified": "2026-01-01T00:00:00.000", "descriptions": [{"lang": "en", "value": "nvd text"}]}}]}).encode()
    with tenant_a.conn() as c:
        sync_feed(c, tenant_a.id, NvdConnector(raw=nvd_doc))
    rep, _ = load("e.json", [osv(cve, name, [{"introduced": "0"}], details="osv text")])
    assert rep["records"] == 1 and rep["upserted"] == 0
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT description FROM vulnerabilities WHERE external_id = :e", e=cve) == "nvd text"
    # An archive of records is read in place; one unusable member fails the whole path and loads nothing.
    with zipfile.ZipFile(tmp_path / "all.zip", "w") as z:
        z.writestr(f"{vid}-z1.json", json.dumps(osv(f"{vid}-z1", name, [{"introduced": "0"}])))
        z.writestr("README.txt", "ignored")
    (tmp_path / "dir").mkdir()
    (tmp_path / "dir" / "one.json").write_text(json.dumps(osv(f"{vid}-d1", name, [{"introduced": "0"}])))
    (tmp_path / "dir" / "notes.txt").write_text("ignored")
    with tenant_a.conn() as c:
        assert import_path(c, tmp_path / "all.zip")["records"] == 1 and import_path(c, tmp_path / "dir")["records"] == 1
        assert import_path(c, tmp_path / "dir")["status"] == "unchanged"
    with zipfile.ZipFile(tmp_path / "bad.zip", "w") as z:
        z.writestr("ok.json", json.dumps(osv(f"{vid}-z2", name, [{"introduced": "0"}])))
        z.writestr("broken.json", "{not json")
    (tmp_path / "not.zip").write_text("plain text")
    (tmp_path / "other.json").write_text(json.dumps({"hello": "world"}))
    (tmp_path / "empty").mkdir()
    for bad in ("bad.zip", "not.zip", "other.json", "empty"):
        with pytest.raises(OsvFileError), tenant_a.conn() as c:
            import_path(c, tmp_path / bad)
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM vulnerabilities WHERE external_id = :e", e=f"{vid}-z2") == 0
        assert scalar(c, "SELECT count(*) FROM reference_datasets WHERE uri = 'file:bad.zip'") == 0


def test_cli_loads_and_queues_rematch(tenant_a, tmp_path, capsys):
    from scripts.osv_import import main
    tag = uuid.uuid4().hex[:10]
    name = f"acip-test-{tag}"
    tenant_a.post("/imports/assets", {"assets": [{"external_id": "h1", "name": "h1", "asset_type": "server"}], "components": [
        {"asset": "h1", "name": name, "version": "1.0.0", "purl": f"pkg:pypi/{name}@1.0.0"}]})
    tenant_a.drain()
    good, broken = tmp_path / "good.json", tmp_path / "broken.json"
    good.write_text(json.dumps([osv(f"TEST-{tag}", name, [{"introduced": "0"}, {"fixed": "1.0.1"}], ecosystem="PyPI")]))
    broken.write_text("{")
    assert main([str(good), str(broken), "--rematch"]) == 1            # one path failed, and says so
    lines = [json.loads(line) for line in capsys.readouterr().out.strip().splitlines()]
    assert [(r.get("file"), r.get("status")) for r in lines[:2]] == [("good.json", "loaded"), ("broken.json", "failed")]
    assert lines[2]["rematch_queued_for_tenants"] >= 1
    tenant_a.drain()
    found = [(f["status"], f["match_basis"]) for f in tenant_a.get("/findings").json()["items"] if f["vulnerability"] == f"TEST-{tag}"]
    assert found == [("open", "purl+pep440_range")]
    assert main([str(good)]) == 0 and json.loads(capsys.readouterr().out)["status"] == "unchanged"


def test_alias_folds_an_osv_match_into_the_record_another_source_holds(tenant_a):
    """One vulnerability on one component is one finding, recorded against the CVE when it is loaded."""
    tag = "t" + uuid.uuid4().hex[:7]
    n = uuid.uuid4().int % 10**8
    name, ghsa, cve, missing = f"acip-test-{tag}", f"TEST-{tag}", f"CVE-2093-{n:08d}", f"CVE-2093-{(n + 1) % 10**8:08d}"
    comps = [{"asset": "h1", "name": name, "version": "1.0.0", "purl": f"pkg:npm/{name}@1.0.0"},                      # package URL only
             {"asset": "h1", "name": "both", "vendor": f"vend{tag}", "product": f"prod_{tag}", "version": "1.0.0",
              "purl": f"pkg:npm/{name}@1.0.0"}]                                                                        # also a CPE-style identity
    tenant_a.post("/imports/assets", {"assets": [{"external_id": "h1", "name": "h1", "asset_type": "server"}], "components": comps})

    def findings():
        with tenant_a.conn() as c:
            return {(r["component"], r["external_id"], r["status"], r["match_basis"], r["advisory"], tuple(r["also"] or ())) for r in rows(c, """
                SELECT sc.name AS component, v.external_id, f.status, f.match_basis, f.provenance->>'advisory' AS advisory,
                       ARRAY(SELECT jsonb_array_elements_text(f.provenance->'also_matched')) AS also
                FROM vulnerability_findings f JOIN vulnerabilities v ON v.id = f.vulnerability_id
                JOIN software_components sc ON sc.id = f.component_id WHERE f.status <> 'resolved'""")}

    def load_osv(filename, record, tmp=[]):  # noqa: B006
        import tempfile
        from pathlib import Path
        d = Path(tmp[0]) if tmp else Path(tmp.append(tempfile.mkdtemp()) or tmp[0])
        (d / filename).write_text(json.dumps(record))
        with tenant_a.conn() as c:
            import_path(c, d / filename)
            return match_findings(c, tenant_a.id)

    rec = osv(ghsa, name, [{"introduced": "0"}, {"fixed": "2.0.0"}], aliases=[cve, missing, "not an id", ghsa])
    assert normalize_osv(rec, synthetic=False)["aliases"] == sorted([cve, missing])
    # The CVE is not loaded yet: the finding stands on the OSV record.
    load_osv("a.json", rec)
    assert findings() == {(name, ghsa, "open", "purl+semver_range", ghsa, ()), ("both", ghsa, "open", "purl+semver_range", ghsa, ())}
    # NVD loads the CVE (a range the second component is inside by vendor and product).
    nvd_doc = json.dumps({"timestamp": "2026-01-01T00:00:00.000", "vulnerabilities": [{"cve": {
        "id": cve, "lastModified": "2026-01-01T00:00:00.000", "descriptions": [{"lang": "en", "value": "test record"}],
        "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [{"vulnerable": True, "versionEndExcluding": "2.0.0",
            "criteria": f"cpe:2.3:a:vend{tag}:prod_{tag}:*:*:*:*:*:*:*:*"}]}]}]}}]}).encode()
    with tenant_a.conn() as c:
        sync_feed(c, tenant_a.id, NvdConnector(raw=nvd_doc))
        counts = match_findings(c, tenant_a.id)
    # Both findings now stand on the CVE; the ones on the OSV record were closed, not duplicated.
    assert counts == {"open": 2, "candidate": 0, "resolved": 2}
    assert findings() == {(name, cve, "open", "purl+semver_range", ghsa, ()),
                          ("both", cve, "open", "vendor_product+version_range", cve, (ghsa,))}
    with tenant_a.conn() as c:
        assert match_findings(c, tenant_a.id) == {"open": 2, "candidate": 0, "resolved": 0}       # stable on a second run
    # The record is withdrawn: its aliases go with it, and only the CVE's own match remains.
    load_osv("b.json", {**rec, "modified": "2026-06-01T00:00:00Z", "withdrawn": "2026-06-01T00:00:00Z"})
    assert findings() == {("both", cve, "open", "vendor_product+version_range", cve, ())}
    # One OSV record is never folded into another OSV record.
    other = f"TEST-{tag}-b"
    load_osv("c.json", osv(other, name, [{"introduced": "0"}], aliases=[ghsa]))
    assert (name, other, "open", "purl+all_versions", other, ()) in findings()
    with pytest.raises(RecordRejected):
        normalize_osv({**rec, "aliases": "CVE-1"}, synthetic=False)


def test_ecosystem_version_ordering():
    from packages.detection.versions import debian_key, pep440_key, scheme_for, semver_key
    order = ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0",
             "1.0.1", "1.10.0", "2.0.0"]                                                  # the example from the SemVer specification
    assert sorted(reversed(order), key=semver_key) == order
    assert semver_key("v1.2") == semver_key("1.2.0") == semver_key("1.2.0+build.5") and semver_key("1") == semver_key("1.0.0")
    assert all(semver_key(bad) is None for bad in ("", "1.0.0-", "1.0.0-a..b", "one", "1.2.3.4", "x" * 200))
    pep = ["1.0.dev1", "1.0a1", "1.0b2", "1.0rc1", "1.0", "1.0.post1", "1.1", "1!0.5"]
    assert sorted(reversed(pep), key=pep440_key) == pep and pep440_key("1.0") == pep440_key("1.0.0") and pep440_key("nope") is None
    deb = ["1.0~rc1-1", "1.0-1", "1.0-1+deb13u1", "1.0-2", "1.0a-1", "1.0+dfsg-1", "1.2-1", "1.10-1", "1:0.9-1"]
    assert sorted(reversed(deb), key=debian_key) == deb
    assert debian_key("3.5.9-1~deb13u1") < debian_key("3.5.10-1~deb13u1") and debian_key("not a version") is None
    assert not debian_key("2.41-12") < debian_key("2.41-12") and debian_key("1.0") < debian_key("1.0-1")
    assert scheme_for("pkg:pypi/x", "ECOSYSTEM") == "pep440" and scheme_for("pkg:deb/debian/x", "ECOSYSTEM") == "debian"
    assert scheme_for("pkg:npm/x", "ECOSYSTEM") == "semver" and scheme_for("pkg:maven/g/a", "SEMVER") == "semver"
    assert scheme_for("pkg:maven/g/a", "ECOSYSTEM") is None and scheme_for(None, None) is None


@pytest.mark.parametrize("ecosystem,purl,events,version,expected", [
    ("PyPI", "pkg:pypi/acip-test-v", [{"introduced": "0"}, {"fixed": "2.0"}], "2.0rc1", ("open", "purl+pep440_range")),
    ("PyPI", "pkg:pypi/acip-test-v", [{"introduced": "0"}, {"fixed": "2.0"}], "2.0.post1", None),
    ("PyPI", "pkg:pypi/acip-test-v", [{"introduced": "1.0"}, {"last_affected": "1.4"}], "1.4.0", ("open", "purl+pep440_range")),
    ("PyPI", "pkg:pypi/acip-test-v", [{"introduced": "1.0"}, {"fixed": "not-a-version"}], "1.2", ("candidate", "purl, range_undecidable")),
    ("Debian:13", "pkg:deb/debian/acip-test-v", [{"introduced": "0"}, {"fixed": "3.5.10-1~deb13u1"}], "3.5.9-1~deb13u1", ("open", "purl+debian_range")),
    ("Debian:13", "pkg:deb/debian/acip-test-v", [{"introduced": "0"}, {"fixed": "3.5.10-1~deb13u1"}], "3.5.10-1~deb13u1", None),
    ("Maven", "pkg:maven/acip.test/v", [{"introduced": "0"}, {"fixed": "2.0.0"}], "1.0.0-RC1", ("candidate", "purl, version_unparseable")),
    ("Maven", "pkg:maven/acip.test/v", [{"introduced": "0"}], "anything at all", ("open", "purl+all_versions")),
])
def test_ecosystem_ordering_in_matching(ecosystem, purl, events, version, expected):
    rec = {"id": "TEST-V", "affected": [{"package": {"ecosystem": ecosystem, "name": "x", "purl": purl},
                                          "ranges": [{"type": "ECOSYSTEM", "events": events}]}]}
    m = match_component(comp(f"{purl}@1", version), {"affected": affected_from_osv(rec)})
    assert (m and (m["status"], m["match_basis"])) == expected


def test_events_out_of_order_a_scoped_package_and_a_version_written_another_way():
    from packages.connectors.osv import _intervals, package_key
    from packages.connectors.sbom import purl_base
    from packages.detection.matching import parse_version
    # "introduced: 0" is read first wherever the file puts it: a fix listed before it is not "every version".
    assert _intervals([{"fixed": "1.2.0"}, {"introduced": "0"}]) == [{"version_end_excluding": "1.2.0"}]
    assert _intervals([{"introduced": "1.0"}, {"introduced": "0"}, {"fixed": "2.0"}]) == [{"version_end_excluding": "2.0"}]
    assert _intervals([{"introduced": "0"}]) == [{"all_versions": True}]
    late = {"affected": affected_from_osv(osv("TEST-9", "acip-test-a", [{"fixed": "1.2.0"}, {"introduced": "0"}]))}
    assert match_component(comp("pkg:npm/acip-test-a@9.0.0", "9.0.0"), late) is None
    assert match_component(comp("pkg:npm/acip-test-a@1.0.0", "1.0.0"), late)["status"] == "open"
    # An npm scope is part of the name, with or without a version, encoded or not.
    for written in ("pkg:npm/@acip-scope/pkg", "pkg:npm/@acip-scope/pkg@1.2.3", "pkg:npm/%40acip-scope/pkg@1.2.3"):
        assert purl_base(written) == "pkg:npm/@acip-scope/pkg", written
    assert package_key({"ecosystem": "npm", "name": "@acip-scope/pkg"}) == "pkg:npm/@acip-scope/pkg"
    # A letter suffix is not a further number: 2.4a is not 2.4.1, and 1.0.1g lies between 1.0.1 and 1.0.2.
    assert parse_version("2.4a") != parse_version("2.4.1")
    assert parse_version("1.0.1") < parse_version("1.0.1g") < parse_version("1.0.2")
    # A listed version written another way is the same version; no version at all is undecided.
    listed = {"affected": affected_from_osv(osv("TEST-8", "acip-test-a", [], versions=["2.0", "v1.2.3"]))}
    for v in ("2.0", "2.0.0", "v2.0", "1.2.3"):
        assert match_component(comp(f"pkg:npm/acip-test-a@{v}", v), listed)["status"] == "open", v
    assert match_component(comp("pkg:npm/acip-test-a@2.0.1", "2.0.1"), listed) is None
    assert match_component(comp("pkg:npm/acip-test-a", None), listed)["status"] == "candidate"
