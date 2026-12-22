"""Offline NVD file import (streamed), the vulnerability product index, and tenant product aliases."""
import copy
import gzip
import io
import json

import pytest

from packages.connectors.feeds import NvdConnector, get_connector, sync_feed
from packages.connectors.nvd_bulk import NvdFileError, import_file, stream_records
from packages.core.db import one, rows, scalar

HEADER = {"resultsPerPage": 0, "startIndex": 0, "totalResults": 0, "format": "NVD_CVE", "version": "2.0",
          "timestamp": "2026-12-01T00:00:00.000"}


def real_records():
    return NvdConnector().doc()["vulnerabilities"]


def retarget(record: dict, cve_id: str, product: str) -> dict:
    """A copy of a real record under a test-only id, vendor and product. The shared reference tables
    outlive a test, so generated records must never match a real CVE id or a real product name."""
    r = copy.deepcopy(record)
    r["cve"]["id"] = cve_id
    for cfg in r["cve"].get("configurations") or []:
        for node in cfg.get("nodes") or []:
            for m in node.get("cpeMatch") or []:
                parts = m["criteria"].split(":")
                parts[3], parts[4] = "acip_test_vendor", product
                m["criteria"] = ":".join(parts)
    return r


def generated(n: int, year: int = 2096) -> list[dict]:
    base = real_records()
    return [retarget(base[i % len(base)], f"CVE-{year}-{100000 + i}", f"acip_test_product_{i % 9}") for i in range(n)]


def write(path, records, gz=True, header=HEADER, tail="]}"):
    body = json.dumps({**header, "vulnerabilities": records})[:-2] + tail
    path.write_bytes(gzip.compress(body.encode()) if gz else body.encode())
    return path


@pytest.mark.parametrize("chunk", [1, 7, 4096, 1 << 20])
def test_stream_yields_every_record_whatever_the_chunk_size(chunk):
    recs = generated(5) + [{"cve": {"id": "CVE-2099-1", "descriptions": [{"lang": "en", "value": "brackets ] } [ { \\ \" in text"}]}}]
    text = json.dumps({**HEADER, "vulnerabilities": recs}, indent=1 if chunk == 7 else None)
    out = list(stream_records(io.StringIO(text), chunk=chunk))
    assert out[0] == {"_header": HEADER} and out[1:] == recs
    assert list(stream_records(io.StringIO('{"vulnerabilities":[]}'), chunk=chunk)) == [{"_header": {}}]


@pytest.mark.parametrize(("text", "msg"), [
    ('{"cves": []}', "no 'vulnerabilities' array"),
    ('{"format":"OTHER","vulnerabilities":[]}', "not in NVD_CVE format"),
    ('{"format":"NVD_CVE","version":"1.1","vulnerabilities":[]}', "unsupported NVD format version"),
    ('{"format":"NVD_CVE","vulnerabilities":[{"cve":{"id":"CVE-2099-1"}},{"cve":', "truncated or malformed"),
    ('{"format":"NVD_CVE","vulnerabilities":[{"cve":{"id":"CVE-2099-1"}}', "truncated or malformed"),
    ('{"format":"NVD_CVE","vulnerabilities":[{"cve": nope}]}', "truncated or malformed"),
    ('{"format" "NVD_CVE","vulnerabilities":[]}', "header is not valid JSON"),
])
def test_stream_refuses_unusable_documents(text, msg):
    with pytest.raises(NvdFileError, match=msg):
        list(stream_records(io.StringIO(text), chunk=16))


def test_offline_file_import_is_streamed_idempotent_and_never_downgrades(tenant_a, tmp_path):
    recs = generated(2500)
    recs[3]["cve"]["vulnStatus"] = "Rejected"
    recs[4]["cve"]["id"] = "not-a-cve"
    recs[5]["cve"]["descriptions"] = [{"lang": "en", "value": "bad \u0000 byte"}]
    recs[6]["cve"]["lastModified"] = "2030-01-01T00:00:00.000"
    path = write(tmp_path / "nvdcve-2.0-2096.json.gz", recs)
    with tenant_a.conn() as c:
        rep = import_file(c, path, batch=400, chunk=3000)
        assert rep["status"] == "loaded" and rep["records"] == rep["upserted"] == 2497 and rep["retracted"] == 0
        assert rep["rejected"] == {"CVE record is marked Rejected by NVD": 1, "missing or malformed cve.id": 1,
                                   "record contains a NUL character": 1}
        ds = one(c, "SELECT * FROM reference_datasets WHERE id = :d", d=rep["dataset_id"])
        assert (ds["source_id"], ds["record_count"], ds["sha256"], ds["uri"]) == ("nvd-cve", 2497, rep["sha256"], "file:nvdcve-2.0-2096.json.gz")
        assert ds["dataset_version"] == "offline-file:2026-12-01T00:00:00.000" and "not endorsed" in ds["license"]
        assert scalar(c, "SELECT count(*) FROM vulnerabilities WHERE external_id LIKE 'CVE-2096-%'") == 2497
        # The product index follows the data without the importer knowing about it.
        v = one(c, "SELECT id, affected FROM vulnerabilities WHERE external_id = 'CVE-2096-100000'")
        indexed = {r["product"] for r in rows(c, "SELECT product FROM vulnerability_products WHERE vulnerability_id = :v", v=v["id"])}
        assert indexed == {a["product"] for a in v["affected"]} == {"acip_test_product_0"}
        # Same bytes again: nothing is read or written.
        again = import_file(c, path)
        assert (again["status"], again["upserted"], again["dataset_id"]) == ("unchanged", 0, rep["dataset_id"])
        assert import_file(c, path, force=True)["status"] == "reapplied"
        # An older copy of a record (another file) does not replace the newer one; a newer copy does.
        older = copy.deepcopy(recs[6])
        older["cve"]["lastModified"], older["cve"]["descriptions"] = "2020-01-01T00:00:00.000", [{"lang": "en", "value": "old text"}]
        newer = copy.deepcopy(recs[7])
        newer["cve"]["lastModified"], newer["cve"]["descriptions"] = "2031-01-01T00:00:00.000", [{"lang": "en", "value": "new text"}]
        newer["cve"]["configurations"] = []
        rep2 = import_file(c, write(tmp_path / "update.json", [older, newer], gz=False))
        assert rep2["status"] == "loaded" and rep2["records"] == 2 and rep2["upserted"] == 1
        assert scalar(c, "SELECT description FROM vulnerabilities WHERE external_id = :e", e=recs[6]["cve"]["id"]) != "old text"
        n7 = one(c, "SELECT id, description FROM vulnerabilities WHERE external_id = :e", e=recs[7]["cve"]["id"])
        assert n7["description"] == "new text"
        assert scalar(c, "SELECT count(*) FROM vulnerability_products WHERE vulnerability_id = :v", v=n7["id"]) == 0
    # A broken file loads nothing at all: the transaction it ran in is rolled back.
    bad = write(tmp_path / "broken.json.gz", generated(50, year=2095), tail="")
    with pytest.raises(NvdFileError), tenant_a.conn() as c:
        import_file(c, bad, batch=10, chunk=2000)
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM vulnerabilities WHERE external_id LIKE 'CVE-2095-%'") == 0
        assert scalar(c, "SELECT count(*) FROM reference_datasets WHERE uri = 'file:broken.json.gz'") == 0


def test_cli_loads_files_and_queues_rematch_for_tenants(tenant_a, tmp_path, capsys):
    from scripts.nvd_import import main
    tenant_a.post("/imports/assets", {"assets": [{"external_id": "h1", "name": "h1", "asset_type": "server"}], "components": [
        {"asset": "h1", "name": "cli-tool", "vendor": "acip_test_vendor", "product": "acip_cli_product", "version": "2.4.49"}]})
    tenant_a.drain()
    assert tenant_a.get("/findings").json()["items"] == []
    recs = [retarget(r, "CVE-2097-41773", "acip_cli_product") for r in real_records() if r["cve"]["id"] == "CVE-2021-41773"]
    write(tmp_path / "a.json.gz", recs)
    (tmp_path / "notes.txt").write_text("ignored")
    write(tmp_path / "z-broken.json", [], gz=False, header={"format": "OTHER"})
    assert main([str(tmp_path), "--rematch"]) == 1          # one file failed, and says so
    lines = [json.loads(line) for line in capsys.readouterr().out.strip().splitlines()]
    assert [(r.get("file"), r.get("status")) for r in lines[:2]] == [("a.json.gz", "loaded"), ("z-broken.json", "failed")]
    assert lines[2]["rematch_queued_for_tenants"] >= 1
    tenant_a.drain()
    found = [f for f in tenant_a.get("/findings").json()["items"] if f["vulnerability"] == "CVE-2097-41773"]
    assert [(f["status"], f["match_basis"]) for f in found] == [("open", "vendor_product+exact_version")]
    assert main([str(tmp_path / "a.json.gz")]) == 0 and json.loads(capsys.readouterr().out)["status"] == "unchanged"


def test_product_alias_maps_inventory_names_to_cpe_identity(tenant_a, tenant_b):
    with tenant_a.conn() as c:
        sync_feed(c, tenant_a.id, get_connector("nvd-cve"))
    inv = {"assets": [{"external_id": "h1", "name": "h1", "asset_type": "server"}], "components": [
        {"asset": "h1", "name": "Apache httpd", "vendor": "Apache Software Foundation", "product": "httpd", "version": "2.4.49"},
        {"asset": "h1", "name": "httpd-old", "vendor": "Apache Software Foundation", "product": "httpd", "version": "2.4.51"}]}
    for t in (tenant_a, tenant_b):
        assert t.post("/imports/assets", inv).status_code == 201
        t.drain()
        assert t.get("/findings").json()["items"] == []        # the inventory's own names match nothing
    body = {"match_vendor": "Apache Software Foundation", "match_product": "httpd", "cpe_vendor": "Apache",
            "cpe_product": "HTTP Server", "note": "confirmed with the platform team"}
    assert tenant_a.post("/product-aliases", body, role="viewer").status_code == 403
    for bad in ({**body, "cpe_product": "x'; DROP"}, {**body, "match_product": "%"}, {**body, "match_vendor": "(*)"},
                {**body, "cpe_vendor": ""}, {**body, "extra": 1}):
        assert tenant_a.post("/product-aliases", bad).status_code == 422
    r = tenant_a.post("/product-aliases", body)
    assert r.status_code == 201, r.text
    alias = r.json()
    assert (alias["match_vendor"], alias["match_product"], alias["cpe_vendor"], alias["cpe_product"]) == (
        "apache_software_foundation", "httpd", "apache", "http_server")
    assert alias["known_in_reference_data"] is True and alias["finding_matches"]["open"] >= 1
    assert tenant_a.post("/product-aliases", body).status_code == 409
    tenant_a.drain()
    found = tenant_a.get("/findings").json()["items"]
    hit = [f for f in found if f["vulnerability"] == "CVE-2021-41773"]
    assert [(f["component_name"], f["status"], f["match_basis"], float(f["confidence"])) for f in hit] == [
        ("Apache httpd", "open", "alias, vendor_product+exact_version", 0.85)]
    assert hit[0]["provenance"]["alias_id"] == alias["id"]
    assert all(f["component_name"] != "httpd-old" or f["vulnerability"] != "CVE-2021-41773" for f in found)  # fixed version
    listing = tenant_a.get("/product-aliases", role="viewer").json()
    assert [a["id"] for a in listing["items"]] == [alias["id"]] and "statement" in listing["note"]
    # An alias for a product the reference data does not know is allowed, and says so.
    other = tenant_a.post("/product-aliases", {"match_product": "Internal Tool", "cpe_vendor": "nobody", "cpe_product": "nothing"}).json()
    assert other["match_vendor"] is None and other["match_product"] == "internal_tool" and other["known_in_reference_data"] is False
    # Another tenant neither sees the alias nor is affected by it, and cannot delete it.
    assert tenant_b.get("/product-aliases").json()["items"] == []
    assert tenant_b.post("/imports/assets", inv).status_code == 201
    tenant_b.drain()
    assert tenant_b.get("/findings").json()["items"] == []
    assert tenant_b.client.delete(f"/api/v1/product-aliases/{alias['id']}", headers=tenant_b.h("tenant_admin")).status_code == 404
    assert tenant_a.client.delete(f"/api/v1/product-aliases/{alias['id']}", headers=tenant_a.h("viewer")).status_code == 403
    # Removing the alias closes the findings that depended on it.
    d = tenant_a.client.delete(f"/api/v1/product-aliases/{alias['id']}", headers=tenant_a.h())
    assert d.status_code == 200 and d.json()["finding_matches"]["resolved"] >= 1
    assert [f["status"] for f in tenant_a.get("/findings").json()["items"] if f["vulnerability"] == "CVE-2021-41773"] == ["resolved"]
    actions = [a["action"] for a in tenant_a.get("/audit", role="auditor").json()["items"]]
    assert "product_alias.create" in actions and "product_alias.delete" in actions
