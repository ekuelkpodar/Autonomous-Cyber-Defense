"""Database-bound detection: evaluates the deterministic rules and upserts deduplicated alerts."""
from datetime import timedelta
from typing import Any

from sqlalchemy import Connection

from packages.core.audit import audit
from packages.core.db import execute, jdump, one, rows, scalar
from packages.core.outbox import enqueue_projection
from packages.detection import rules as R
from packages.risk.scoring import RiskInputs, score

BURST_LOOKAROUND = timedelta(hours=24)  # how far around new events an episode is reassembled
SEVERITY_AS_CVSS = {"info": 0.0, "low": 2.5, "medium": 5.0, "high": 7.5, "critical": 9.5}


def _priority(conn: Connection, cand: dict[str, Any]) -> dict[str, Any]:
    asset = one(conn, "SELECT criticality, internet_exposed FROM assets WHERE id = :a", a=cand["asset_id"]) or {}
    cvss, epss = SEVERITY_AS_CVSS[cand["severity"]], None
    if cand.get("finding_id"):
        v = one(conn, """SELECT v.cvss_score, v.epss FROM vulnerability_findings f
                         JOIN vulnerabilities v ON v.id = f.vulnerability_id WHERE f.id = :f""",
                f=cand["finding_id"]) or {}
        cvss = float(v["cvss_score"]) if v.get("cvss_score") is not None else cvss
        epss = float(v["epss"]) if v.get("epss") is not None else None
    return score(RiskInputs(cvss_score=cvss, epss=epss, criticality=asset.get("criticality"),
                            internet_exposed=asset.get("internet_exposed"),
                            kev_listed=bool(cand.get("kev_escalation"))))


def upsert_alert(conn: Connection, tenant_id: str, cand: dict[str, Any]) -> str:
    """Returns 'created', 'updated', 'unchanged' or 'suppressed'."""
    rule: R.Rule = cand["rule"]
    existing = one(conn, "SELECT id, evidence, severity FROM alerts WHERE dedup_key = :k", k=cand["dedup_key"])
    if not existing and scalar(conn, """SELECT 1 FROM alerts WHERE rule_id = :r AND asset_id = :a
                                        AND suppressed_until > now() LIMIT 1""", r=rule.id, a=cand["asset_id"]):
        audit(conn, tenant_id=tenant_id, actor_id=None, action="alert.suppressed", object_type="alert",
              decision="skip", reason=f"active suppression for rule {rule.id} on asset",
              evidence_refs=cand["event_ids"])
        return "suppressed"
    pr = _priority(conn, cand)
    if existing:
        if existing["evidence"] == cand["evidence"] and existing["severity"] == cand["severity"]:
            alert_id, outcome = existing["id"], "unchanged"
        else:
            execute(conn, """UPDATE alerts SET severity = :s, title = :ti, reasons = CAST(:re AS jsonb),
                               evidence = CAST(:ev AS jsonb), priority = :p, priority_detail = CAST(:pd AS jsonb),
                               window_start = :ws, window_end = :we, rule_version = :rv,
                               updated_at = now(), version = version + 1 WHERE id = :id""",
                    ws=cand["window_start"], we=cand["window_end"], rv=rule.version,
                    id=existing["id"], s=cand["severity"], ti=cand["title"], re=jdump(cand["reasons"]),
                    ev=jdump(cand["evidence"]), p=pr["score"], pd=jdump(pr))
            alert_id, outcome = existing["id"], "updated"
    else:
        alert_id = scalar(conn, """
            INSERT INTO alerts (tenant_id, rule_id, rule_version, dedup_key, severity, asset_id, finding_id,
               title, reasons, evidence, window_start, window_end, kev_escalation, priority, priority_detail,
               provenance)
            VALUES (:t, :rid, :rv, :k, :s, :a, :f, :ti, CAST(:re AS jsonb), CAST(:ev AS jsonb), :ws, :we, :kev,
               :p, CAST(:pd AS jsonb), CAST(:prov AS jsonb))
            ON CONFLICT (tenant_id, dedup_key) DO NOTHING RETURNING id""",
                          t=tenant_id, rid=rule.id, rv=rule.version, k=cand["dedup_key"], s=cand["severity"],
                          a=cand["asset_id"], f=cand.get("finding_id"), ti=cand["title"],
                          re=jdump(cand["reasons"]), ev=jdump(cand["evidence"]), ws=cand["window_start"],
                          we=cand["window_end"], kev=bool(cand.get("kev_escalation")), p=pr["score"],
                          pd=jdump(pr), prov=jdump({"rule": f"{rule.id}@{rule.version}", "inferred": True}))
        if alert_id is None:  # concurrent insert won the race
            return "unchanged"
        outcome = "created"
        audit(conn, tenant_id=tenant_id, actor_id=None, action="alert.created", object_type="alert",
              object_id=str(alert_id), reason=f"rule {rule.id}@{rule.version}", evidence_refs=cand["event_ids"])
    for eid in cand["event_ids"]:
        execute(conn, """INSERT INTO alert_events (tenant_id, alert_id, event_id) VALUES (:t, :a, :e)
                         ON CONFLICT DO NOTHING""", t=tenant_id, a=alert_id, e=eid)
    return outcome


def _upsert_burst(conn: Connection, tenant_id: str, asset_id: str, episode: dict[str, Any]) -> str:
    """One alert per episode. The alert is found by time overlap, so it stays the same alert when
    late events move the episode's start or end. If late events join two episodes that already
    had alerts, the oldest alert continues and the others are closed as merged."""
    prior = rows(conn, """SELECT id, dedup_key FROM alerts WHERE rule_id = :r AND rule_version = :v AND asset_id = :a
                          AND window_start <= :e AND window_end >= :s ORDER BY created_at, id""",
                 r=R.AUTH_BURST.id, v=R.AUTH_BURST.version, a=asset_id, s=episode["start"], e=episode["end"])
    outcome = upsert_alert(conn, tenant_id, R.eval_auth_burst(tenant_id, asset_id, episode,
                                                             prior[0]["dedup_key"] if prior else None))
    for dup in prior[1:]:
        if execute(conn, """UPDATE alerts SET status = 'closed', disposition_note = :n, updated_at = now(),
                              version = version + 1 WHERE id = :i AND status <> 'closed'""",
                   i=dup["id"], n=f"merged into alert {prior[0]['id']}: late events joined two episodes"):
            audit(conn, tenant_id=tenant_id, actor_id=None, action="alert.merged", object_type="alert",
                  object_id=str(dup["id"]), reason=f"merged into {prior[0]['id']}")
    return outcome


def detect_events(conn: Connection, tenant_id: str, import_job_id: str) -> dict[str, int]:
    """Evaluate event rules for what one import job touched. Episodes are recomputed from the
    database, so late-arriving events are included and never silently dropped."""
    out = {"created": 0, "updated": 0, "unchanged": 0, "suppressed": 0}
    evs = rows(conn, "SELECT * FROM events WHERE import_job_id = :j", j=import_job_id)
    touched: dict[str, list[Any]] = {}
    changed: set[str] = set()
    for e in evs:
        if e["event_class"] == "authentication" and e["outcome"] == "failure":
            touched.setdefault(str(e["asset_id"]), []).append(e["observed_at"])
    for asset_id, times in sorted(touched.items()):
        lo, hi = min(times), max(times)
        nearby = rows(conn, """SELECT id, event_class, outcome, observed_at FROM events
                               WHERE asset_id = :a AND event_class = 'authentication' AND outcome = 'failure'
                                 AND observed_at >= :lo AND observed_at <= :hi""",
                      a=asset_id, lo=lo - BURST_LOOKAROUND, hi=hi + BURST_LOOKAROUND)
        for episode in R.burst_episodes(nearby):
            if episode["end"] < lo or episode["start"] > hi:
                continue  # not touched by this import
            out[_upsert_burst(conn, tenant_id, asset_id, episode)] += 1
            changed.add(asset_id)
    for e in evs:
        cand = R.eval_control_drift(tenant_id, e) or R.eval_sensor_alert(tenant_id, e)
        if cand:
            out[upsert_alert(conn, tenant_id, cand)] += 1
            changed.add(str(e["asset_id"]))
    if out["created"] or out["updated"]:
        # Alerts and their events belong to the asset they were raised on.
        enqueue_projection(conn, tenant_id, changed)
    return out


def detect_findings(conn: Connection, tenant_id: str, asset_ids: list[str] | None = None) -> dict[str, int]:
    """Evaluate the finding rules. With ``asset_ids`` only the findings of those assets, which is right when
    only their findings changed (an import); a change of reference data needs the whole tenant."""
    out = {"created": 0, "updated": 0, "unchanged": 0, "suppressed": 0}
    changed: set[str] = set()
    scope = "" if not asset_ids else " AND f.asset_id = ANY(CAST(:assets AS uuid[]))"
    params = {} if not asset_ids else {"assets": sorted({str(a) for a in asset_ids})}
    for f in rows(conn, """SELECT f.*, v.external_id, v.kev_listed, v.kev_date_added, v.namespace AS vuln_namespace
                           FROM vulnerability_findings f JOIN vulnerabilities v ON v.id = f.vulnerability_id
                           WHERE f.status = 'open' AND v.kev_listed""" + scope, **params):
        cand = R.eval_kev_finding(tenant_id, f)
        if cand:
            status = upsert_alert(conn, tenant_id, cand)
            out[status] += 1
            if status in ("created", "updated"):
                changed.add(str(f["asset_id"]))
    enqueue_projection(conn, tenant_id, changed)
    return out
