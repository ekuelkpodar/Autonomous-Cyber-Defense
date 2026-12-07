"""SBOM import (capabilities 066 / 067): parse CycloneDX, validate package URLs, correlate CVE candidates."""
import json
from pathlib import Path

import pytest

from packages.connectors.feeds import NvdConnector, sync_feed
from packages.connectors.sbom import SbomError, parse_cyclonedx, parse_purl

ROOT = Path(__file__).resolve().parents[1]
SBOM = json.loads((ROOT / "fixtures/synthetic/demo_web_sbom.cdx.json").read_text())


def test_purl_parsing_and_rejection():
    p = parse_purl("pkg:maven/org.apache.struts/struts2-core@2.5.10?type=jar#sub/path")
    assert p == {"type": "maven", "namespace": "org.apache.struts", "name": "struts2-core", "version": "2.5.10",
                 "qualifiers": {"type": "jar"}, "subpath": "sub/path"}
    assert parse_purl("pkg:npm/%40angular/core@16.0.0")["namespace"] == "@angular"
    assert parse_purl("pkg:generic/openssl")["version"] is None
    for bad in ("npm:left-pad@1.0.0", "pkg:", "pkg:npm", "pkg:npm/", "pkg:9bad/x", "pkg:npm/x@", "pkg:npm/a//x@1",
                "pkg:npm/x@1?novalue", "pkg:npm/" + "x" * 1000, None, 7):
        with pytest.raises(ValueError):
            parse_purl(bad)


def test_cyclonedx_parsing_keeps_good_components_and_reports_bad_ones():
    out = parse_cyclonedx(SBOM)
    assert out["meta"]["spec_version"] == "1.5" and out["meta"]["serial_number"].startswith("urn:uuid:")
    names = [c["display_name"] for c in out["components"]]
    assert names == ["http_server", "openssl", "org.apache.struts/struts2-core", "ognl/ognl", "left-pad",
                     "@acip-fixture/demo-parser"]   # nested one included
    httpd = out["components"][0]
    assert (httpd["vendor"], httpd["product"]) == ("apache", "http_server")
    assert out["components"][1]["vendor"] is None            # no CPE: vendor is not guessed from the package URL
    assert [r for r, _ in out["rejected"]] == ["a package URL starts with 'pkg:'"]
    for doc, msg in (([], "not a CycloneDX"), ({"bomFormat": "SPDX"}, "not a CycloneDX"),
                     ({"bomFormat": "CycloneDX", "specVersion": "1.1"}, "unsupported specVersion"),
                     ({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": {}}, "must be a list")):
        with pytest.raises(SbomError, match=msg):
            parse_cyclonedx(doc)
    deep: dict = {"name": "leaf"}
    for _ in range(12):
        deep = {"name": "n", "components": [deep]}
    with pytest.raises(SbomError, match="nested deeper"):
        parse_cyclonedx({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [deep]})
    mismatches = parse_cyclonedx({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"name": "a", "version": "1.0", "purl": "pkg:npm/a@2.0"},
        {"name": "b", "version": "1.0", "cpe": "cpe:2.3:a:v:b:2.0:*:*:*:*:*:*:*"},
        {"name": "c", "cpe": "cpe:/a:old:style"}, {"version": "1"}, "text", {"name": "d", "version": 5},
        {"name": "dup", "version": "1"}, {"name": "dup", "version": "1"}]})
    assert [c["name"] for c in mismatches["components"]] == ["dup"] and len(mismatches["rejected"]) == 6


def test_sbom_import_correlates_findings_and_replaces_previous_sbom(tenant_a, tenant_b):
    tenant_a.seed(events=False)
    tenant_b.seed(events=False)
    with tenant_a.conn() as c:
        sync_feed(c, tenant_a.id, NvdConnector())
    post = lambda t, doc, asset="demo-web-01", **kw: t.client.post(  # noqa: E731
        f"/api/v1/imports/sbom?asset={asset}", headers=t.h(kw.get("role", "analyst")), content=json.dumps(doc))
    r = post(tenant_a, SBOM)
    assert r.status_code == 201, r.text
    job = r.json()
    assert (job["kind"], job["accepted"], job["duplicates"], job["quarantined"]) == ("sbom", 6, 0, 1)
    assert job["detail"]["sbom"]["serial_number"] == SBOM["serialNumber"] and job["detail"]["components_removed"] == 0
    tenant_a.drain()
    web = tenant_a.asset_id("demo-web-01")
    comps = {c["name"]: c for c in tenant_a.get(f"/assets/{web}").json()["components"]}
    assert set(comps) >= {"http_server", "openssl", "org.apache.struts/struts2-core", "ognl/ognl", "left-pad"}
    assert comps["left-pad"]["purl"] == "pkg:npm/left-pad@1.3.0" and comps["left-pad"]["provenance"]["source"] == "cyclonedx"
    findings = {(f["vulnerability"], f["status"], f["match_basis"]) for f in tenant_a.get("/findings").json()["items"]
                if f["vulnerability"].startswith("CVE-")}
    # A CPE gives a confirmed match; a bare name gives a candidate that a person has to check.
    assert ("CVE-2021-41773", "open", "vendor_product+exact_version") in findings, findings
    assert any(f[0] == "CVE-2014-0160" and f[1] == "candidate" and f[2] == "product_name_only" for f in findings), findings
    assert tenant_a.get("/quarantine").json()["items"][0]["kind"] == "sbom:component"
    # Same document again: nothing new.
    again = post(tenant_a, SBOM).json()
    assert (again["accepted"], again["duplicates"], again["quarantined"]) == (0, 6, 1)
    assert len(tenant_a.get("/quarantine").json()["items"]) == 1          # the bad entry is not stored twice
    # A newer SBOM without the web server: its component is marked removed and its findings resolve.
    newer = {**SBOM, "version": 2, "components": [c for c in SBOM["components"] if c["name"] in ("openssl", "left-pad")]}
    r = post(tenant_a, newer).json()
    assert (r["accepted"], r["duplicates"], r["detail"]["components_removed"]) == (0, 2, 4)
    tenant_a.drain()
    names = {c["name"] for c in tenant_a.get(f"/assets/{web}").json()["components"]}
    assert "http_server" not in names and "Demo Web Server" in names        # the manually imported one is untouched
    status = {f["vulnerability"]: f["status"] for f in tenant_a.get("/findings").json()["items"]}
    assert status["CVE-2021-41773"] == "resolved" and status["CVE-2014-0160"] == "candidate"
    assert not any("http_server" in n["props"]["name"] for n in
                   tenant_a.get("/graph/nodes", params={"label": "SoftwareComponent"}).json()["items"])
    # It comes back if a later SBOM lists it again.
    assert post(tenant_a, SBOM).json()["accepted"] == 4
    # Refusals: unknown asset, another tenant's asset id space, wrong role, bad documents.
    assert post(tenant_a, SBOM, asset="no-such-asset").status_code == 404
    assert post(tenant_a, SBOM, role="viewer").status_code == 403
    assert post(tenant_a, {"bomFormat": "SPDX"}).json()["error"]["code"] == "invalid_sbom"
    assert tenant_a.client.post("/api/v1/imports/sbom?asset=demo-web-01", headers=tenant_a.h(), content="{not json").status_code == 400
    b_web = tenant_b.asset_id("demo-web-01")
    assert all(c["provenance"]["source"] != "cyclonedx" for c in tenant_b.get(f"/assets/{b_web}").json()["components"])
