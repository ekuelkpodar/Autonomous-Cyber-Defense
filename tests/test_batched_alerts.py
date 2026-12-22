"""Finding detection writes alerts in batches (owner decision D-11): same alerts as one at a time, one chained audit entry each."""
from packages.connectors.feeds import get_connector, sync_feed
from packages.core.audit import audit_many, verify_chain
from packages.core.db import execute, rows, scalar
from packages.detection import engine
from packages.detection import rules as R

INV = {"assets": [{"external_id": f"b{i}", "name": f"b{i}", "asset_type": "server", "criticality": 1 + i % 5, "internet_exposed": i % 2 == 0}
                  for i in range(7)],
       "components": [{"asset": f"b{i}", "name": "httpd", "vendor": "apache", "product": "http_server", "version": "2.4.49"} for i in range(7)]}
ALERTS = """SELECT a.external_id AS asset, l.rule_id, l.rule_version, l.severity, l.title, l.reasons, l.evidence, l.priority,
                   l.priority_detail, l.kev_escalation, l.provenance, l.status, l.window_start, l.window_end,
                   v.external_id AS advisory, f.asset_id = l.asset_id AS finding_is_the_assets,
                   l.dedup_key = encode(sha256(convert_to(concat_ws('|', l.tenant_id, l.rule_id || '@' || l.rule_version, l.asset_id, '-', v.external_id), 'UTF8')), 'hex')
                     AS dedup_key_is_the_rules
            FROM alerts l JOIN assets a ON a.id = l.asset_id
            LEFT JOIN vulnerability_findings f ON f.id = l.finding_id LEFT JOIN vulnerabilities v ON v.id = f.vulnerability_id
            ORDER BY a.external_id, l.title"""


def _detect(tenant):
    with tenant.conn() as c:
        sync_feed(c, tenant.id, get_connector("nvd-cve"))
        sync_feed(c, tenant.id, get_connector("cisa-kev"))
    assert tenant.post("/imports/assets", INV).status_code == 201
    tenant.drain()
    with tenant.conn() as c:
        return rows(c, ALERTS), rows(c, "SELECT action, object_id, decision, reason FROM audit_log WHERE action LIKE 'alert.%' ORDER BY seq")


def test_batched_detection_writes_the_alerts_and_audit_entries_the_single_path_writes(tenant_a, tenant_b, monkeypatch):
    monkeypatch.setattr(engine, "FINDING_BATCH", 3)                       # several batches, the last one partial
    batched, batched_audit = _detect(tenant_a)
    monkeypatch.setattr(engine, "_write_finding_batch", lambda conn, t, cands: [engine.upsert_alert(conn, t, c) for c in cands])
    single, single_audit = _detect(tenant_b)
    assert len(batched) >= 7 and batched == single
    assert all(r["advisory"] and r["finding_is_the_assets"] and r["dedup_key_is_the_rules"] for r in batched)   # each alert points at its own asset's finding
    assert [(e["action"], e["decision"], e["reason"]) for e in batched_audit] == [(e["action"], e["decision"], e["reason"]) for e in single_audit]
    with tenant_a.conn() as c:
        # One audit entry per alert, naming it, and the chain holds across batch boundaries.
        ids = {str(r["id"]) for r in rows(c, "SELECT id FROM alerts")}
        assert sorted(e["object_id"] for e in batched_audit if e["action"] == "alert.created") == sorted(ids)
        assert verify_chain(c)["ok"] is True
        # Sequence order is chain order: each entry's previous hash is the hash of the entry before it.
        log = rows(c, "SELECT prev_hash, entry_hash FROM audit_log ORDER BY seq")
        assert all(log[i]["prev_hash"] == log[i - 1]["entry_hash"] for i in range(1, len(log)))
        # A second run finds everything unchanged and writes nothing.
        before = scalar(c, "SELECT count(*) FROM audit_log")
        again = engine.detect_findings(c, tenant_a.id)
        assert again["created"] == 0 and again["unchanged"] == len(batched) and scalar(c, "SELECT count(*) FROM audit_log") == before


def test_a_batch_keeps_suppression_updates_repeats_and_races_as_the_single_path_has_them(tenant_a):
    _detect(tenant_a)
    with tenant_a.conn() as c:
        fs = rows(c, """SELECT f.*, v.external_id, v.kev_listed, v.kev_date_added, v.namespace AS vuln_namespace, a.external_id AS asset_ext
                        FROM vulnerability_findings f JOIN vulnerabilities v ON v.id = f.vulnerability_id JOIN assets a ON a.id = f.asset_id
                        WHERE f.status = 'open' AND v.kev_listed ORDER BY a.external_id, v.external_id""")
        by_asset = {f["asset_ext"]: f for f in fs}
        cand = lambda ext, **kw: {**R.eval_kev_finding(tenant_a.id, by_asset[ext]), **kw}  # noqa: E731
        execute(c, "UPDATE alerts SET suppressed_until = now() + interval '1 day' WHERE asset_id = :a", a=by_asset["b0"]["asset_id"])
        before = scalar(c, "SELECT count(*) FROM audit_log")
        out = engine._write_finding_batch(c, tenant_a.id, [
            cand("b0", dedup_key="test-new-key-on-a-suppressed-asset"),          # suppressed: an audit entry, no alert
            cand("b1"),                                                           # exists and is the same
            cand("b2", severity="critical"),                                      # exists and changed: the single path updates it
            cand("b3", dedup_key="test-new-key"),                                 # new
            cand("b3", dedup_key="test-new-key"),                                 # the same key again in one batch
        ])
        assert out == ["suppressed", "unchanged", "updated", "created", "unchanged"]
        added = rows(c, "SELECT action, decision FROM audit_log ORDER BY seq OFFSET :n", n=before)
        assert [(e["action"], e["decision"]) for e in added] == [("alert.suppressed", "skip"), ("alert.created", "allow")]
        assert scalar(c, "SELECT count(*) FROM alerts WHERE dedup_key = 'test-new-key'") == 1
        assert scalar(c, "SELECT count(*) FROM alerts WHERE dedup_key = 'test-new-key-on-a-suppressed-asset'") == 0
        assert scalar(c, "SELECT severity FROM alerts WHERE dedup_key = :k", k=cand("b2")["dedup_key"]) == "critical"
        assert verify_chain(c)["ok"] is True
        # An empty batch of entries takes no lock and writes nothing.
        assert audit_many(c, tenant_a.id, []) == 0
