"""T02 / T03: replay produces no duplicates; invalid input is quarantined; stale and failed
sources are visible; failed jobs retry durably."""
import json
from datetime import UTC, datetime, timedelta

from packages.connectors.feeds import KevConnector, SyntheticAdvisoryConnector, sync_feed
from packages.core.db import rows, scalar
from packages.core.outbox import enqueue
from tests.conftest import ROOT, make_event
from workers.outbox import HANDLERS, MAX_ATTEMPTS, run_once


def test_t02_event_replay_creates_no_duplicate_events_or_alerts(tenant_a):
    tenant_a.seed()
    before = (tenant_a.get("/overview").json()["events"], len(tenant_a.get("/alerts").json()["items"]))
    assert before == (8, 3)
    ev = json.loads((ROOT / "fixtures/synthetic/demo_a_events.json").read_text())["events"]
    for e in ev:
        e["tenant_id"] = tenant_a.slug
    job = tenant_a.post("/imports/events", {"events": ev}).json()
    assert (job["accepted"], job["duplicates"], job["quarantined"]) == (0, 8, 0)
    inv = json.loads((ROOT / "fixtures/synthetic/demo_a_inventory.json").read_text())
    tenant_a.post("/imports/assets", inv)
    tenant_a.drain()
    assert (tenant_a.get("/overview").json()["events"], len(tenant_a.get("/alerts").json()["items"])) == before
    assert tenant_a.get("/overview").json()["assets"] == 3
    assert len(tenant_a.get("/findings").json()["items"]) == 1
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM alert_events") == 7
        from packages.graph.projection import reconcile
        state = reconcile(c, tenant_a.id)   # replay produced no duplicate or stale graph rows
        assert state["consistent"] and state["projected_edges"] == state["source_edges"] > 0


def test_t02_feed_replay_is_idempotent(tenant_a):
    with tenant_a.conn() as c:
        first = sync_feed(c, tenant_a.id, SyntheticAdvisoryConnector())
        n = scalar(c, "SELECT count(*) FROM vulnerabilities WHERE namespace = 'synthetic'")
        again = sync_feed(c, tenant_a.id, SyntheticAdvisoryConnector())
        assert again["status"] == "unchanged" and first["sha256"] == again["sha256"]
        assert scalar(c, "SELECT count(*) FROM vulnerabilities WHERE namespace = 'synthetic'") == n == 2
        assert scalar(c, "SELECT count(*) FROM reference_datasets WHERE source_id = 'synthetic-advisories'") == 1


def test_t03_invalid_and_cross_tenant_events_are_quarantined_not_dropped(tenant_a, tenant_b):
    tenant_a.seed(events=False)
    batch = [
        make_event(1),
        make_event(2, observed_at="yesterday-ish"),                 # malformed timestamp
        {"schema_version": "1.0", "event_id": "evt-3"},             # missing fields
        make_event(4, asset="asset-that-does-not-exist"),           # invalid reference
        make_event(5, tenant_id=tenant_b.slug),                     # cross-tenant reference
        make_event(6, unexpected_field="x"),                        # unknown field rejected
        "not-an-object",
        make_event(7, schema_version="9.9"),
    ]
    job = tenant_a.post("/imports/events", {"events": batch}).json()
    assert (job["total"], job["accepted"], job["quarantined"]) == (8, 1, 7)
    q = tenant_a.get("/quarantine").json()["items"]
    assert len(q) == 7
    reasons = " | ".join(i["reason"] for i in q)
    assert "cross_tenant_reference" in reasons and "unknown_asset_reference" in reasons and "schema:" in reasons
    assert "yesterday-ish" not in reasons  # submitted values are not echoed into reasons
    assert tenant_a.get("/overview").json()["quarantined_unresolved"] == 7
    assert tenant_b.get("/quarantine").json()["items"] == []
    # Invalid JSON body: structured error, nothing ingested.
    r = tenant_a.client.post("/api/v1/imports/events", headers={**tenant_a.h(), "content-type": "application/json"}, content=b"{not json")
    assert r.status_code == 422 and r.json()["error"]["code"] == "validation_error"
    r = tenant_a.client.post("/api/v1/imports/assets", headers={**tenant_a.h(), "content-type": "application/json"}, content=b"{not json")
    assert r.status_code == 400


def test_t03_invalid_inventory_records_quarantined(tenant_a):
    r = tenant_a.post("/imports/assets", {"assets": [
        {"external_id": "ok-1", "name": "ok", "asset_type": "server"},
        {"external_id": "bad-1", "name": "bad", "asset_type": "server", "criticality": 11},
        {"external_id": "bad-2", "name": "bad", "asset_type": "server", "services": ["no-such-service"]}],
        "components": [{"asset": "ghost", "name": "x"}]}).json()
    assert (r["accepted"], r["quarantined"]) == (1, 3)


def test_t03_csv_asset_import(tenant_a):
    csv_body = "external_id,name,asset_type,criticality,internet_exposed,tags\ncsv-1,CSV host,server,3,true,a|b\ncsv-2,,server,,,\n"
    r = tenant_a.client.post("/api/v1/imports/assets", headers={**tenant_a.h(), "content-type": "text/csv"}, content=csv_body)
    assert r.status_code == 201 and (r.json()["accepted"], r.json()["quarantined"]) == (1, 1)
    a = tenant_a.get("/assets").json()["items"][0]
    assert a["criticality"] == 3 and a["internet_exposed"] is True and a["tags"] == ["a", "b"] and a["data_label"] == "imported"


def test_t03_malformed_feed_records_quarantined_and_stale_feed_visible(tenant_a, tmp_path):
    doc = {"catalogVersion": "test-1", "dateReleased": "2026-01-01T00:00:00Z", "vulnerabilities": [
        {"cveID": "CVE-2099-00001", "vendorProject": "TestVendor", "product": "TestProduct", "vulnerabilityName": "test entry", "dateAdded": "2026-01-01"},
        {"cveID": "not-a-cve", "dateAdded": "2026-01-01"},
        {"cveID": "CVE-2099-00002", "dateAdded": "01/02/2026"}]}
    raw = json.dumps(doc).encode()
    conn_obj = KevConnector(raw=raw)
    conn_obj.retrieved_at = datetime.now(UTC) - timedelta(days=30)
    with tenant_a.conn() as c:
        r = sync_feed(c, tenant_a.id, conn_obj)
        assert (r["status"], r["records"], r["quarantined"]) == ("loaded", 1, 2)
        assert scalar(c, "SELECT kev_listed FROM vulnerabilities WHERE external_id = 'CVE-2099-00001'") is True
        assert scalar(c, "SELECT count(*) FROM quarantine WHERE kind = 'feed:cisa-kev'") == 2
    kev = next(f for f in tenant_a.get("/connectors").json()["feeds"] if f["connector_id"] == "cisa-kev")
    assert kev["freshness"] == "stale" and kev["age_hours"] > 72  # stale is distinct from "no findings"
    # A source that cannot be parsed fails loudly and leaves prior data untouched.
    try:
        with tenant_a.conn() as c:
            sync_feed(c, tenant_a.id, KevConnector(raw=b'{"vulnerabilities": "oops"}'))
        raise AssertionError("expected failure")
    except ValueError:
        pass
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM reference_datasets WHERE source_id = 'cisa-kev' AND dataset_version = 'test-1'") == 1


def test_real_kev_snapshot_contract():
    """Contract test against the bundled, unmodified public snapshot (no network)."""
    k = KevConnector()
    page, nxt = k.fetch(None, 500)
    assert len(page) == 500 and nxt == "500"
    norm = [k.normalize(r) for r in k.doc()["vulnerabilities"]]
    assert len(norm) == k.doc()["count"] and all(n["kev_listed"] and n["namespace"] == "public" for n in norm)
    assert all(n["cvss_score"] is None and n["affected"] == [] for n in norm)  # KEV carries neither


def test_t03_failed_job_retries_durably_then_dead_letters(tenant_a, engines):
    _admin, app = engines
    calls = {"n": 0}

    def flaky(conn, tenant_id, payload):
        calls["n"] += 1
        if calls["n"] < 3:
            raise RuntimeError("transient failure")

    handlers = {**HANDLERS, "test.flaky": flaky, "test.broken": lambda c, t, p: 1 / 0}
    with tenant_a.conn() as c:
        enqueue(c, tenant_a.id, "test.flaky")
        enqueue(c, tenant_a.id, "test.broken")

    def make_available():
        with tenant_a.conn() as c:
            c.exec_driver_sql("UPDATE outbox SET available_at = now() WHERE status = 'pending'")

    for _ in range(MAX_ATTEMPTS + 1):
        run_once(app, handlers=handlers)
        make_available()
    with tenant_a.conn() as c:
        got = {r["topic"]: r for r in rows(c, "SELECT topic, status, attempts, last_error FROM outbox")}
    assert got["test.flaky"]["status"] == "done" and got["test.flaky"]["attempts"] == 3
    assert got["test.broken"]["status"] == "dead" and got["test.broken"]["attempts"] == MAX_ATTEMPTS
    assert "ZeroDivisionError" in got["test.broken"]["last_error"]
    assert tenant_a.get("/overview").json()["outbox_dead"] == 1


def test_feed_fetch_refuses_urls_outside_the_allowlist():
    """SSRF guard: refusal happens before any network connection is attempted."""
    import pytest

    from packages.connectors.safe_fetch import FetchRefused, fetch_json_bytes
    for url in ("https://example.com/feed.json", "http://www.cisa.gov/feed.json", "https://www.cisa.gov:8443/x",
                "https://169.254.169.254/latest/meta-data", "file:///etc/passwd", "https://www.cisa.gov.evil.example/x"):
        with pytest.raises(FetchRefused):
            fetch_json_bytes(url, ("www.cisa.gov",))
