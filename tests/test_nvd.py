"""NVD CPE applicability, EPSS and the matcher. Uses the bundled public subsets; no network."""
import json
import uuid
from datetime import UTC, datetime

import pytest

from packages.connectors.base import RecordRejected
from packages.connectors.cpe import affected_from_nvd, parse_cpe23
from packages.connectors.feeds import FEED_IDS, EpssConnector, KevConnector, NvdConnector, get_connector, sync_feed
from packages.connectors.ingest import match_findings
from packages.connectors.safe_fetch import FetchRefused, fetch_json_bytes
from packages.core.db import one, scalar
from packages.detection.matching import match_component, parse_version


@pytest.fixture(scope="module")
def nvd():
    c = NvdConnector()
    return {r["external_id"]: r for r in map(c.normalize, c.doc()["vulnerabilities"])}


def comp(vendor, product, version, **extra):
    return {"name": product, "vendor": vendor, "product": product, "component_version": version, **extra}


def test_cpe23_parsing():
    c = parse_cpe23("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*")
    assert (c["part"], c["vendor"], c["product"], c["version"], c["update"]) == ("a", "apache", "http_server", "2.4.49", "*")
    assert parse_cpe23(r"cpe:2.3:a:example\:corp:prod\.x:1.0:*:*:*:*:*:*:*")["vendor"] == "example:corp"
    for bad in (None, "", "cpe:/a:apache:http_server:2.4.49", "cpe:2.3:a:apache:http_server", "cpe:2.3:x:a:b:1:*:*:*:*:*:*:*",
                "cpe:2.3:a:*:*:*:*:*:*:*:*:*:*"):
        assert parse_cpe23(bad) is None


def test_version_parsing_is_conservative():
    assert parse_version("2.4.49") == (2, 4, 49) and parse_version("1.0.1g") == (1, 0, 1.07)
    assert parse_version("1.0.1") < parse_version("1.0.1a") < parse_version("1.0.1g")
    for v in (None, "", "12.1-55.300", "9.0.0.M1", "2.0-beta9", "latest", "1.2.x"):
        assert parse_version(v) is None


def test_real_nvd_subset_contract(nvd):
    """Contract test against the bundled, unmodified public records."""
    meta = json.loads((NvdConnector().dir / "SNAPSHOT.json").read_text())
    assert sorted(nvd) == sorted(meta["cve_ids"]) and len(nvd) == 14 and "not endorsed" in meta["notice"]
    for r in nvd.values():
        assert r["namespace"] == "public" and r["kev_listed"] is False and r["kev_date_added"] is None  # KEV is not taken from NVD
        assert 0 < r["cvss_score"] <= 10 and r["cvss_source"].startswith("nvd:") and r["cvss_vector"].startswith("CVSS:3.1/")
        assert r["affected"] and r["source_modified_at"].tzinfo is not None and r["description"]
        assert all(a["vendor"] and a["product"] and a["part"] in ("a", "o", "h") for a in r["affected"])
    assert nvd["CVE-2021-44228"]["cvss_score"] == 10.0
    assert any(a.get("platform_condition") for a in nvd["CVE-2021-44228"]["affected"])


@pytest.mark.parametrize(("cve", "component", "status", "basis"), [
    ("CVE-2021-41773", comp("apache", "http_server", "2.4.49"), "open", "vendor_product+exact_version"),
    ("CVE-2021-41773", comp("Apache", "HTTP Server", "2.4.49"), "open", "vendor_product+exact_version"),
    ("CVE-2021-41773", comp("apache", "http_server", "2.4.51"), None, None),            # fixed version
    ("CVE-2021-41773", comp("nginx", "http_server", "2.4.49"), None, None),             # contradicting vendor
    ("CVE-2021-44228", comp("apache", "log4j", "2.14.1"), "open", "vendor_product+version_range"),
    ("CVE-2021-44228", comp("apache", "log4j", "2.17.1"), None, None),
    ("CVE-2021-44228", comp(None, "log4j", "2.14.1"), "candidate", "product_name_only"),
    ("CVE-2021-44228", comp("apache", "log4j", "2.0-beta9"), "candidate", "vendor_product, version_unparseable"),
    ("CVE-2014-0160", comp("openssl", "openssl", "1.0.1f"), "open", "vendor_product+version_range"),
    ("CVE-2014-0160", comp("openssl", "openssl", "1.0.1g"), None, None),                # the fixed letter release
    ("CVE-2014-0160", comp("openssl", "openssl", "1.0.0"), None, None),
    ("CVE-2024-3094", comp("tukaani", "xz", "5.6.1"), "open", "vendor_product+exact_version"),
    ("CVE-2024-3094", comp("tukaani", "xz", "5.4.6"), None, None),
    ("CVE-2023-34362", comp("progress", "moveit_transfer", "2023.0.1"), "open", "vendor_product+version_range"),
    ("CVE-2023-34362", comp("progress", "moveit_transfer", "2023.0.2"), None, None),
    # Applicability that the inventory cannot confirm stays a candidate.
    ("CVE-2021-44228", comp("siemens", "6bk1602-0aa12-0tp0_firmware", "2.6.0"), "candidate",
     "vendor_product+version_range, platform_condition_unverified"),
    ("CVE-2023-4966", comp("citrix", "netscaler_application_delivery_controller", "13.1"), "candidate",
     "vendor_product, range_undecidable"),
    ("CVE-2021-26855", comp("microsoft", "exchange_server", "2013"), "candidate", "vendor_product, update_level_unverified"),
    ("CVE-2019-0708", comp("microsoft", "windows_7", None), "candidate", "vendor_product, version_unparseable"),
])
def test_t06_real_cpe_applicability(nvd, cve, component, status, basis):
    m = match_component(component, nvd[cve])
    assert (m and m["status"], m and m["match_basis"]) == (status, basis)


def test_component_cpe_supplies_identity(nvd):
    c = {"name": "httpd", "cpe": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"}
    assert match_component(c, nvd["CVE-2021-41773"])["status"] == "open"
    c["cpe"] = "cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*"
    assert match_component(c, nvd["CVE-2021-41773"]) is None
    # Declared fields win over the CPE name.
    assert match_component({**c, "vendor": "apache", "product": "http_server", "component_version": "2.4.49"},
                           nvd["CVE-2021-41773"])["status"] == "open"


def test_affected_from_nvd_flags():
    cfg = [{"operator": "AND", "nodes": [
                {"operator": "OR", "cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:v:app:*:*:*:*:*:*:*:*",
                                                 "versionStartExcluding": "1.0", "versionEndIncluding": "1.5"}]},
                {"operator": "OR", "cpeMatch": [{"vulnerable": False, "criteria": "cpe:2.3:o:v:os:-:*:*:*:*:*:*:*"}]}]},
           {"nodes": [{"operator": "OR", "cpeMatch": [
                {"vulnerable": True, "criteria": "cpe:2.3:a:v:everything:*:*:*:*:*:*:*:*"},
                {"vulnerable": True, "criteria": "cpe:2.3:a:v:everything:*:*:*:*:*:*:*:*"},      # duplicate
                {"vulnerable": True, "criteria": "cpe:2.3:a:v:ed:*:*:*:*:enterprise:*:*:*", "versionEndExcluding": "3.0"},
                {"vulnerable": True, "criteria": "not-a-cpe"}]},
                      {"operator": "OR", "negate": True, "cpeMatch": [
                          {"vulnerable": True, "criteria": "cpe:2.3:a:v:neg:1.0:*:*:*:*:*:*:*"}]}]}]
    by = {a["product"]: a for a in affected_from_nvd(cfg)}
    assert set(by) == {"app", "everything", "ed", "neg"}
    assert by["app"] == {"vendor": "v", "product": "app", "part": "a", "version_start_excluding": "1.0",
                         "version_end_including": "1.5", "platform_condition": True}
    assert by["everything"]["all_versions"] is True and by["ed"]["qualifier"] is True and by["neg"]["qualifier"] is True
    adv = {"affected": list(by.values())}
    assert match_component(comp("v", "app", "1.0"), adv) is None                           # start is exclusive
    assert match_component(comp("v", "app", "1.5"), adv)["status"] == "candidate"            # platform unverified
    assert match_component(comp("v", "everything", "7"), adv) == {
        "status": "open", "match_basis": "vendor_product+all_versions", "confidence": 0.8}
    assert match_component(comp("v", "ed", "2.0"), adv)["match_basis"] == "vendor_product+version_range, qualifier_unverified"
    assert affected_from_nvd([]) == [] and affected_from_nvd([{"nodes": [{}]}]) == []


def test_t03_nvd_malformed_and_rejected_records():
    c = NvdConnector()
    for bad in ({}, {"cve": "x"}, {"cve": {"id": "nope"}}, {"cve": {"id": "CVE-2099-0001", "vulnStatus": "Rejected"}},
                {"cve": {"id": "CVE-2099-0001", "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 42}}]}}},
                {"cve": {"id": "CVE-2099-0001", "metrics": {"cvssMetricV31": [{"cvssData": {}}]}}},
                {"cve": {"id": "CVE-2099-0001", "lastModified": "yesterday"}},
                {"cve": {"id": "CVE-2099-0001", "configurations": "oops"}}):
        with pytest.raises(RecordRejected):
            c.normalize(bad)
    ok = c.normalize({"cve": {"id": "CVE-2099-0001"}})  # sparse but valid: nothing is invented
    assert ok["cvss_score"] is None and ok["affected"] == [] and ok["description"] is None
    with pytest.raises(RecordRejected):
        NvdConnector(raw=b'{"vulnerabilities": 1}').doc()
    e = EpssConnector()
    for bad in ({}, {"cve": "CVE-2099-0001"}, {"cve": "CVE-2099-0001", "epss": "1.5", "date": "2026-01-01"},
                {"cve": "CVE-2099-0001", "epss": "x", "date": "2026-01-01"}, {"cve": "CVE-2099-0001", "epss": "0.1", "date": ""}):
        with pytest.raises(RecordRejected):
            e.normalize(bad)
    with pytest.raises(RecordRejected):
        EpssConnector(raw=b"{}").doc()


def test_nvd_live_window_is_paged_allowlisted_and_never_truncated():
    calls = []

    def fake_fetch(url, allowed_hosts):
        calls.append((url, allowed_hosts))
        index = int(url.rsplit("startIndex=", 1)[1])
        page = [{"cve": {"id": f"CVE-2099-{10000 + i}"}} for i in range(index, min(index + 2, 5))]
        return json.dumps({"totalResults": 5, "timestamp": "2026-12-06T00:00:00.000", "vulnerabilities": page}).encode()

    now = datetime(2026, 12, 6, tzinfo=UTC)
    c = NvdConnector(live=True, fetch=fake_fetch, page_pause_s=0, window_days=500, now=now)
    assert len(c.doc()["vulnerabilities"]) == 5 and len(calls) == 3 and c.window_days == 120  # API maximum
    assert all(h == ("services.nvd.nist.gov",) and u.startswith("https://services.nvd.nist.gov/rest/json/cves/2.0?lastModStartDate=2026-08-08T")
               for u, h in calls)
    assert c.dataset_meta()["dataset_version"].startswith("modified-window:")
    with pytest.raises(RecordRejected, match="more than 2 pages"):
        NvdConnector(live=True, fetch=fake_fetch, page_pause_s=0, max_pages=2, now=now).load()
    with pytest.raises(RecordRejected):
        NvdConnector(live=True, fetch=lambda u, h: b'{"oops": 1}', page_pause_s=0).load()
    # The real fetcher refuses anything outside the connector allowlist before any network use.
    for url in ("https://evil.example/rest/json/cves/2.0", "http://services.nvd.nist.gov/x", "https://services.nvd.nist.gov:8443/x"):
        with pytest.raises(FetchRefused):
            fetch_json_bytes(url, NvdConnector.spec.allowed_hosts)
    assert EpssConnector.spec.allowed_hosts == () and isinstance(get_connector("first-epss", live=True), EpssConnector)
    assert FEED_IDS.index("first-epss") > FEED_IDS.index("nvd-cve")


REAL_STACK = {"data_label": "synthetic", "source": "synthetic-fixture:nvd-test",
              "assets": [{"external_id": "lab-app-01", "name": "Lab app server (synthetic)", "asset_type": "server",
                          "criticality": 5, "internet_exposed": True},
                         {"external_id": "lab-app-02", "name": "Lab patched server (synthetic)", "asset_type": "server",
                          "criticality": 2, "internet_exposed": False}],
              "components": [
                  {"asset": "lab-app-01", "name": "log4j-core", "vendor": "apache", "product": "log4j", "version": "2.14.1"},
                  {"asset": "lab-app-01", "name": "httpd", "cpe": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"},
                  {"asset": "lab-app-01", "name": "log4j", "version": "2.12.0"},
                  {"asset": "lab-app-02", "name": "log4j-core", "vendor": "apache", "product": "log4j", "version": "2.17.1"},
                  {"asset": "lab-app-02", "name": "xz", "vendor": "tukaani", "product": "xz", "version": "5.4.6"}]}


def test_real_cve_end_to_end_kev_nvd_epss(tenant_a, tenant_b):
    """Public KEV + NVD + EPSS snapshots against a synthetic inventory: real CVEs are matched by
    version, enriched, prioritised and alerted on; patched versions produce nothing."""
    with tenant_a.conn() as c:
        for cid in FEED_IDS:
            assert sync_feed(c, tenant_a.id, get_connector(cid))["status"] in ("loaded", "unchanged", "reapplied")
        v = one(c, "SELECT * FROM vulnerabilities WHERE external_id = 'CVE-2021-44228'")
        # Each source owns its own columns and none overwrites another.
        assert v["kev_listed"] is True and v["kev_date_added"] is not None and v["title"]           # CISA KEV
        assert float(v["cvss_score"]) == 10.0 and len(v["affected"]) > 100 and v["source_modified_at"]  # NVD
        assert 0 < float(v["epss"]) <= 1 and v["epss_date"] is not None                               # FIRST EPSS
        assert scalar(c, "SELECT source_id FROM reference_datasets WHERE id = :d", d=v["dataset_id"]) == "nvd-cve"
        assert scalar(c, "SELECT source_id FROM reference_datasets WHERE id = :d", d=v["kev_dataset_id"]) == "cisa-kev"
        # Re-running every feed changes nothing (idempotent) and keeps all three sources' data.
        again = {cid: sync_feed(c, tenant_a.id, get_connector(cid))["status"] for cid in FEED_IDS}
        assert set(again.values()) == {"unchanged"}
        sync_feed(c, tenant_a.id, KevConnector())
        v2 = one(c, "SELECT * FROM vulnerabilities WHERE external_id = 'CVE-2021-44228'")
        assert (v2["affected"], v2["cvss_score"], v2["epss"], v2["kev_listed"]) == (v["affected"], v["cvss_score"], v["epss"], True)
    r = tenant_a.post("/imports/assets", REAL_STACK)
    assert r.status_code == 201 and r.json()["quarantined"] == 0, r.text
    tenant_a.drain()
    findings = {(f["asset_external_id"], f["component_name"], f["vulnerability"]): f for f in tenant_a.get("/findings").json()["items"]}
    log4j = findings[("lab-app-01", "log4j-core", "CVE-2021-44228")]
    assert log4j["status"] == "open" and log4j["match_basis"] == "vendor_product+version_range"
    assert log4j["vulnerability_namespace"] == "public" and log4j["vulnerability_source"] == "nvd-cve" and log4j["kev_listed"] is True
    assert log4j["asset_data_label"] == "synthetic" and log4j["risk_score"] > 90 and log4j["risk_uncertainty"] == "low"
    for cve in ("CVE-2021-41773", "CVE-2021-42013"):   # identity taken from the component's CPE name
        assert findings[("lab-app-01", "httpd", cve)]["status"] == "open"
    assert findings[("lab-app-01", "log4j", "CVE-2021-44228")]["status"] == "candidate"   # no vendor: name only
    assert not [k for k in findings if k[0] == "lab-app-02"]                              # patched versions
    assert len(findings) == 4
    kev_alerts = [a for a in tenant_a.get("/alerts").json()["items"] if a["rule_id"] == "kev-finding"]
    assert sorted(a["evidence"]["vulnerability"] for a in kev_alerts) == ["CVE-2021-41773", "CVE-2021-42013", "CVE-2021-44228"]
    assert all(a["evidence"]["namespace"] == "public" and a["kev_escalation"] for a in kev_alerts)  # candidate raises none
    feeds = {f["connector_id"]: f for f in tenant_a.get("/connectors").json()["feeds"]}
    # The bundled snapshot has a fixed retrieval time, so its freshness depends on the day the test runs:
    # within the feed's 168 hours it is fresh, after that it must be reported stale, never fresh.
    from datetime import UTC, datetime
    retrieved = datetime.fromisoformat(feeds["nvd-cve"]["dataset"]["retrieved_at"])
    age_h = (datetime.now(UTC) - retrieved).total_seconds() / 3600
    assert feeds["nvd-cve"]["freshness"] == ("fresh" if age_h <= 168 else "stale")
    assert feeds["nvd-cve"]["data_classification"] == "public"
    assert feeds["first-epss"]["mode"] == "offline-snapshot" and feeds["nvd-cve"]["mode"] == "offline-snapshot"
    # Reference data is shared, findings are not.
    assert tenant_b.get("/findings").json()["items"] == []
    assert tenant_b.get("/vulnerabilities", params={"q": "CVE-2021-44228"}).json()["items"][0]["cvss_score"] == 10.0


def _nvd_doc(cve_id, product, end_excluding, modified):
    return json.dumps({"timestamp": modified, "vulnerabilities": [{"cve": {
        "id": cve_id, "lastModified": modified, "descriptions": [{"lang": "en", "value": "test record"}],
        "metrics": {"cvssMetricV31": [{"source": "test", "type": "Primary", "cvssData": {"baseScore": 7.5, "vectorString": "CVSS:3.1/AV:N"}}]},
        "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [{
            "vulnerable": True, "criteria": f"cpe:2.3:a:testvendor:{product}:*:*:*:*:*:*:*:*",
            "versionEndExcluding": end_excluding}]}]}]}}]}).encode()


def test_corrected_advisory_closes_and_reopens_findings(tenant_a):
    """When reference data changes, findings follow it; analyst dispositions and newer data win."""
    tag = uuid.uuid4().int % 10**8
    cve, product = f"CVE-2099-{tag:08d}", f"prod_{tag}"
    tenant_a.post("/imports/assets", {"assets": [{"external_id": "h1", "name": "h1", "asset_type": "server"}], "components": [
        {"asset": "h1", "name": product, "vendor": "testvendor", "product": product, "version": "3.2.0"}]})

    def status():
        with tenant_a.conn() as c:
            return one(c, "SELECT status, provenance FROM vulnerability_findings")

    def load(end, modified):
        with tenant_a.conn() as c:
            r = sync_feed(c, tenant_a.id, NvdConnector(raw=_nvd_doc(cve, product, end, modified)))
            return r, match_findings(c, tenant_a.id)

    r, counts = load("4.0.0", "2026-01-01T00:00:00.000")
    assert r["status"] == "loaded" and counts == {"open": 1, "candidate": 0, "resolved": 0} and status()["status"] == "open"
    _, counts = load("3.0.0", "2026-02-01T00:00:00.000")            # NVD narrows the range: 3.2.0 is no longer affected
    assert counts == {"open": 0, "candidate": 0, "resolved": 1}
    assert status()["status"] == "resolved" and status()["provenance"]["resolved_reason"] == "no longer matched by reference data"
    r, counts = load("9.0.0", "2026-01-15T00:00:00.000")            # an OLDER record must not replace newer data
    assert r["upserted"] == 0 and counts["open"] == 0 and status()["status"] == "resolved"
    _, counts = load("5.0.0", "2026-03-01T00:00:00.000")            # widened again: the auto-closed finding reopens
    assert counts["open"] == 1 and status()["status"] == "open" and "resolved_by" not in status()["provenance"]
    with tenant_a.conn() as c:                                       # an analyst's disposition is never overridden
        c.exec_driver_sql("UPDATE vulnerability_findings SET status = 'false_positive'")
        assert match_findings(c, tenant_a.id)["open"] == 1
    assert status()["status"] == "false_positive"


def test_epss_applies_to_later_vulnerabilities_and_never_goes_backwards(tenant_a):
    tag = uuid.uuid4().int % 10**8
    cve = f"CVE-2098-{tag:08d}"

    def epss(score, day):
        return EpssConnector(raw=json.dumps({"data": [{"cve": cve, "epss": score, "date": day}, {"cve": "bogus"}]}).encode())

    with tenant_a.conn() as c:
        first = sync_feed(c, tenant_a.id, epss("0.5", "2026-06-01"))   # vulnerability not known yet: nothing to annotate
        assert (first["status"], first["upserted"], first["quarantined"]) == ("loaded", 0, 1)
        assert scalar(c, "SELECT count(*) FROM vulnerabilities WHERE external_id = :e", e=cve) == 0  # EPSS never creates records
        sync_feed(c, tenant_a.id, NvdConnector(raw=_nvd_doc(cve, f"p{tag}", "2.0", "2026-01-01T00:00:00.000")))
        again = sync_feed(c, tenant_a.id, epss("0.5", "2026-06-01"))   # same snapshot, re-applied
        assert (again["status"], again["upserted"]) == ("reapplied", 1)
        assert scalar(c, "SELECT count(*) FROM quarantine WHERE kind = 'feed:first-epss'") == 1       # not quarantined twice
        assert sync_feed(c, tenant_a.id, epss("0.5", "2026-06-01"))["status"] == "unchanged"
        sync_feed(c, tenant_a.id, epss("0.9", "2026-05-01"))           # older score is ignored
        assert float(scalar(c, "SELECT epss FROM vulnerabilities WHERE external_id = :e", e=cve)) == 0.5
        sync_feed(c, tenant_a.id, epss("0.7", "2026-07-01"))
        row = one(c, "SELECT epss, epss_date FROM vulnerabilities WHERE external_id = :e", e=cve)
        assert float(row["epss"]) == 0.7 and str(row["epss_date"]) == "2026-07-01"


def test_a_cve_that_nvd_rejects_later_stops_matching_and_an_older_rejection_changes_nothing(tenant_a):
    tag = uuid.uuid4().int % 10**8
    cve, product = f"CVE-2098-{tag:08d}", f"prod_{tag}"
    tenant_a.post("/imports/assets", {"assets": [{"external_id": "h1", "name": "h1", "asset_type": "server"}], "components": [
        {"asset": "h1", "name": product, "vendor": "testvendor", "product": product, "version": "3.2.0"}]})

    def rejected(modified):
        doc = json.dumps({"timestamp": modified, "vulnerabilities": [{"cve": {"id": cve, "lastModified": modified,
                                                                               "vulnStatus": "Rejected"}}]}).encode()
        with tenant_a.conn() as c:
            return sync_feed(c, tenant_a.id, NvdConnector(raw=doc)), match_findings(c, tenant_a.id)

    with tenant_a.conn() as c:
        sync_feed(c, tenant_a.id, NvdConnector(raw=_nvd_doc(cve, product, "4.0.0", "2026-02-01T00:00:00.000")))
        assert match_findings(c, tenant_a.id)["open"] == 1
    r, counts = rejected("2026-01-01T00:00:00.000")                  # older than what is held: nothing is taken back
    assert r["quarantined"] == 1 and r.get("retracted", 0) == 0 and counts["open"] == 1
    r, counts = rejected("2026-03-01T00:00:00.000")
    assert r["quarantined"] == 1 and r["retracted"] == 1 and counts == {"open": 0, "candidate": 0, "resolved": 1}
    with tenant_a.conn() as c:                                       # the row stays, with its text, and affects nothing
        row = one(c, "SELECT description, affected FROM vulnerabilities WHERE external_id = :e", e=cve)
        assert row == {"description": "test record", "affected": []}
        assert scalar(c, "SELECT count(*) FROM quarantine WHERE kind = 'feed:nvd-cve'") == 2


def test_a_component_cpe_with_an_update_field_is_not_compared_as_the_plain_release():
    from packages.detection.matching import component_identity, match_component
    adv = {"affected": [{"vendor": "testvendor", "product": "acip_test_p", "version_end_excluding": "1.0"}]}
    plain = {"name": "p", "cpe": "cpe:2.3:a:testvendor:acip_test_p:1.0:*:*:*:*:*:*:*"}
    rc = {"name": "p", "cpe": "cpe:2.3:a:testvendor:acip_test_p:1.0:rc1:*:*:*:*:*:*"}
    assert component_identity(plain)[2] == "1.0" and match_component(plain, adv) is None
    assert component_identity(rc)[2] == "1.0-rc1" and match_component(rc, adv)["status"] == "candidate"
