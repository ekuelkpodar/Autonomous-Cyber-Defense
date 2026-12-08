"""SBOM import (capabilities 066 / 067): parse CycloneDX, validate package URLs, correlate CVE candidates."""
import json
from pathlib import Path

import pytest

from packages.connectors.feeds import NvdConnector, sync_feed
from packages.connectors.sbom import SbomError, file_sha256, parse_cyclonedx, parse_purl, parse_sbom, parse_spdx

ROOT = Path(__file__).resolve().parents[1]
SBOM = json.loads((ROOT / "fixtures/synthetic/demo_web_sbom.cdx.json").read_text())
SPDX_BYTES = (ROOT / "fixtures/synthetic/demo_web_sbom.spdx.json").read_bytes()
SPDX = json.loads(SPDX_BYTES)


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


def test_component_hashes_are_checked_for_form():
    sha = "ab" * 32
    cdx = lambda comps: parse_cyclonedx({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": comps})  # noqa: E731
    ok = cdx([{"name": "a", "version": "1", "hashes": [{"alg": "SHA-256", "content": sha.upper()}, {"alg": "SHA-1", "content": "0" * 40}]},
              {"name": "b", "version": "1"}])
    assert ok["components"][0]["hashes"] == {"SHA-256": sha, "SHA-1": "0" * 40} and ok["components"][1]["hashes"] == {}
    bad = cdx([{"name": "a", "hashes": [{"alg": "SHA-256", "content": "abc"}]},             # too short
               {"name": "b", "hashes": [{"alg": "SHA-256", "content": "zz" * 32}]},          # not hexadecimal
               {"name": "c", "hashes": [{"alg": "CRC32", "content": "deadbeef"}]},           # not a recognised algorithm
               {"name": "d", "hashes": [{"alg": "SHA-256", "content": sha}, {"alg": "SHA-256", "content": "cd" * 32}]},
               {"name": "e", "hashes": {"SHA-256": sha}}, {"name": "f", "hashes": [{"alg": "SHA-256"}]},
               {"name": "g", "hashes": [{"alg": "MD5", "content": "0" * 32}] * 21}])
    assert bad["components"] == [] and [r for r, _ in bad["rejected"]] == [
        "SHA-256 hash is not 64 hexadecimal characters", "SHA-256 hash is not 64 hexadecimal characters",
        "hash algorithm is not recognised", "two different SHA-256 hashes for one component",
        "hashes must be a list of at most 20 entries", "a hash needs an algorithm and a value",
        "hashes must be a list of at most 20 entries"]
    # One package listed twice: hashes are merged when they agree, and the second entry is refused when they do not.
    twice = cdx([{"name": "a", "version": "1", "hashes": [{"alg": "SHA-256", "content": sha}]},
                 {"name": "a", "version": "1", "hashes": [{"alg": "SHA-1", "content": "1" * 40}]},
                 {"name": "a", "version": "1", "hashes": [{"alg": "SHA-256", "content": "cd" * 32}]}])
    assert twice["components"][0]["hashes"] == {"SHA-256": sha, "SHA-1": "1" * 40}
    assert [r for r, _ in twice["rejected"]] == ["listed twice with different SHA-256 hashes"]


def test_spdx_parsing():
    out = parse_sbom(SPDX)
    assert out["format"] == "spdx" and out["parser_version"] == "spdx-json-1.0" and parse_sbom(SBOM)["format"] == "cyclonedx"
    assert out["meta"] == {"spec_version": "SPDX-2.3", "serial_number": SPDX["documentNamespace"], "bom_version": None,
                           "timestamp": "2026-01-15T10:00:00Z", "subject": "demo-web"}
    comps = {c["display_name"]: c for c in out["components"]}
    assert list(comps) == ["http_server", "left-pad", "@acip-fixture/demo-parser"]     # the described package is the subject
    assert (comps["http_server"]["vendor"], comps["http_server"]["product"], comps["http_server"]["purl"]) == ("apache", "http_server", None)
    pad = comps["left-pad"]
    assert pad["purl"] == "pkg:npm/left-pad@1.3.0" and pad["type"] == "library" and pad["bom_ref"] == "SPDXRef-Package-left-pad"
    assert set(pad["hashes"]) == {"SHA-1", "SHA-256"} and pad["hashes"]["SHA-256"] == pad["hashes"]["SHA-256"].lower()   # SHA224 is not kept
    parser = comps["@acip-fixture/demo-parser"]
    assert parser["cpe"] is None and parser["vendor"] is None and parser["purl"].startswith("pkg:npm/%40acip-fixture/")  # two CPEs: none is used
    assert [r for r, _ in out["rejected"]] == ["SHA-256 hash is not 64 hexadecimal characters"]
    pkg = lambda **kw: parse_spdx({"spdxVersion": "SPDX-2.3", "packages": [{"name": "x", "versionInfo": "1", **kw}]})  # noqa: E731
    ref = lambda loc, kind="purl": {"referenceType": kind, "referenceLocator": loc}  # noqa: E731
    assert pkg(externalRefs=[ref("pkg:npm/x@1"), ref("pkg:npm/y@1")])["rejected"][0][0] == "more than one package URL for one package"
    assert pkg(externalRefs=[ref("pkg:npm/x@2")])["rejected"][0][0] == "package URL version differs from the component version"
    assert pkg(externalRefs=[ref("npm/x")])["rejected"][0][0] == "a package URL starts with 'pkg:'"
    assert pkg(externalRefs={})["rejected"] and pkg(externalRefs=[{"referenceType": "purl"}])["rejected"] and pkg(checksums="x")["rejected"]
    assert pkg(checksums=[{"algorithm": "CRC32", "checksumValue": "00"}])["rejected"][0][0] == "hash algorithm is not recognised"
    assert pkg(checksums=[{"algorithm": "BLAKE2b_256", "checksumValue": "0" * 64}])["components"][0]["hashes"] == {"BLAKE2b-256": "0" * 64}
    assert parse_spdx({"spdxVersion": "SPDX-2.2"})["components"] == []
    for doc, msg in (({"spdxVersion": "SPDX-3.0"}, "unsupported spdxVersion"), ({"spdxVersion": "SPDX-2.3", "packages": {}}, "must be a list"),
                     ({"spdxVersion": 2}, "not an SPDX"), ([], "not an SPDX")):
        with pytest.raises(SbomError, match=msg):
            parse_spdx(doc)
    for doc in ({}, [], "x", {"bomFormat": "SPDX"}, {"bomFormat": "CycloneDX", "spdxVersion": "SPDX-2.3"}):
        with pytest.raises(SbomError):
            parse_sbom(doc)


def test_spdx_import_document_digest_and_hash_differences(tenant_a, tenant_b):
    tenant_a.seed(events=False)
    tenant_b.seed(events=False)
    with tenant_a.conn() as c:
        sync_feed(c, tenant_a.id, NvdConnector())

    def post(t, body, asset="demo-web-01", digest=None):
        q = f"&sha256={digest}" if digest else ""
        return t.client.post(f"/api/v1/imports/sbom?asset={asset}{q}", headers=t.h("analyst"),
                             content=body if isinstance(body, bytes) else json.dumps(body))

    assert post(tenant_a, SBOM).status_code == 201                         # an earlier CycloneDX list for the same asset
    digest = file_sha256(SPDX_BYTES)
    # A digest that does not fit the file: refused before anything is read from it.
    wrong = post(tenant_a, SPDX_BYTES, digest="0" * 64)
    assert wrong.status_code == 422 and wrong.json()["error"]["code"] == "sbom_digest_mismatch"
    assert post(tenant_a, SPDX_BYTES + b" ", digest=digest).status_code == 422          # one byte more is another file
    assert post(tenant_a, SPDX_BYTES, digest="xyz").status_code == 422
    web = tenant_a.asset_id("demo-web-01")
    assert all(c["provenance"]["source"] != "spdx" for c in tenant_a.get(f"/assets/{web}").json()["components"])
    job = post(tenant_a, SPDX_BYTES, digest=digest.upper()).json()
    integrity = job["detail"]["integrity"]
    assert (job["detail"]["source"], job["quarantined"], job["detail"]["components_removed"]) == ("spdx", 1, 3)
    assert integrity == {"file_sha256": digest, "document_digest": "matched the supplied digest", "signature": "not verified",
                         "components_with_hashes": 2, "components_without_hashes": 1, "hash_differences": 0,
                         "hash_difference_examples": []}
    tenant_a.drain()
    comps = {c["name"]: c for c in tenant_a.get(f"/assets/{web}").json()["components"]}
    assert comps["left-pad"]["provenance"]["source"] == "spdx" and len(comps["left-pad"]["hashes"]["SHA-256"]) == 64
    assert "openssl" not in comps and "Demo Web Server" in comps            # the SPDX list replaced the CycloneDX one only
    findings = {(f["vulnerability"], f["status"]) for f in tenant_a.get("/findings").json()["items"]}
    assert ("CVE-2021-41773", "open") in findings
    # Without a digest the import still works and says that nothing was checked.
    plain = post(tenant_a, SPDX_BYTES).json()
    assert plain["detail"]["integrity"]["document_digest"] == "not checked: no digest supplied" and plain["accepted"] == 0
    # The same package and version, now with another SHA-256: recorded, and reported as a difference.
    changed = json.loads(SPDX_BYTES)
    changed["packages"][2]["checksums"][1]["checksumValue"] = "ef" * 32
    diff = post(tenant_a, changed).json()
    assert diff["accepted"] == 1 and diff["detail"]["integrity"]["hash_differences"] == 1
    ex = diff["detail"]["integrity"]["hash_difference_examples"][0]
    assert (ex["component"], ex["algorithm"], ex["compared_with"], ex["now"]) == (
        "left-pad", "SHA-256", "the earlier record for this asset", "ef" * 32)
    assert tenant_a.get(f"/assets/{web}").json()["components"] and post(tenant_a, changed).json()["detail"]["integrity"]["hash_differences"] == 0
    # Another asset of the same tenant lists that package with the first hash: the difference names the asset.
    other = post(tenant_a, SPDX_BYTES, asset="demo-idp-01").json()
    ex = other["detail"]["integrity"]["hash_difference_examples"]
    assert [(e["component"], e["compared_with"]) for e in ex] == [("left-pad", "asset demo-web-01")]
    # Another tenant's records are never compared.
    b = post(tenant_b, changed).json()
    assert b["detail"]["integrity"]["hash_differences"] == 0
