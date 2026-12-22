"""Retention: nothing is deleted without a period, a dry run deletes nothing, and evidence is kept."""
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy.exc import DBAPIError

from apps.api.settings import get_settings
from packages.core.db import execute, rows, scalar
from packages.core.retention import get_settings as retention_settings
from packages.core.retention import remove_files, run_retention, set_settings


def _counts(t):
    with t.conn() as c:
        return {k: scalar(c, f"SELECT count(*) FROM {k}") for k in ("events", "alert_events", "alerts", "exports", "quarantine", "audit_log")}


def _age(t, days):
    """Make everything look ``days`` old (the test stands in for the passing of time)."""
    with t.conn() as c:
        execute(c, "UPDATE events SET ingested_at = now() - make_interval(days => :d)", d=days)
        execute(c, "UPDATE exports SET created_at = now() - make_interval(days => :d)", d=days)
        execute(c, "UPDATE quarantine SET updated_at = now() - make_interval(days => :d)", d=days)


def test_nothing_is_deleted_without_a_period_and_a_dry_run_deletes_nothing(tenant_a):
    tenant_a.seed()
    _age(tenant_a, 4000)
    before = _counts(tenant_a)
    assert before["events"] > before["alert_events"] > 0
    with tenant_a.conn() as c:
        assert retention_settings(c)["events_days"] is None
        report = run_retention(c, tenant_a.id, apply=True)             # applied, but no period is set
    assert all(k == {"enabled": False, "due": 0, "deleted": 0, "note": "no period set: everything is kept"}
               for k in report["kinds"].values()) and report["files"] == []
    assert _counts(tenant_a) == before
    with tenant_a.conn() as c:
        set_settings(c, tenant_a.id, None, {"events_days": 30, "exports_days": 30, "quarantine_resolved_days": 7})
        dry = run_retention(c, tenant_a.id)                              # periods set, but a dry run
    assert dry["applied"] is False and dry["kinds"]["events"]["due"] > 0 and dry["kinds"]["events"]["deleted"] == 0
    assert _counts(tenant_a) == before


def test_retention_deletes_only_what_is_due_and_keeps_evidence(tenant_a, tenant_b, tmp_path):
    tenant_a.seed()
    tenant_b.seed()
    # A quarantined record, resolved by a person; a second one left unresolved.
    bad = [{"external_id": "", "name": "no id", "asset_type": "server"}, {"external_id": "", "name": "no id 2", "asset_type": "server"}]
    assert tenant_a.post("/imports/assets", {"assets": bad}).json()["quarantined"] == 2
    q = tenant_a.get("/quarantine").json()["items"]
    assert tenant_a.post(f"/quarantine/{q[0]['id']}/resolve", role="viewer").status_code == 403
    assert tenant_a.post(f"/quarantine/{q[0]['id']}/resolve").json() == {"id": q[0]["id"], "resolved": True}
    assert tenant_a.post(f"/quarantine/{q[0]['id']}/resolve").status_code == 200                   # idempotent
    assert tenant_b.post(f"/quarantine/{q[0]['id']}/resolve").status_code == 404                   # not another tenant's
    # An evidence bundle on disk.
    alert_ids = [a["id"] for a in tenant_a.get("/alerts").json()["items"]]
    inc = tenant_a.post("/incidents", {"title": "retention test", "severity": "low", "alert_ids": alert_ids}).json()
    export = tenant_a.post("/exports", {"incident_id": inc["id"]}).json()
    with tenant_a.conn() as c:
        path = Path(scalar(c, "SELECT path FROM exports WHERE id = :i", i=export["id"]))
    assert path.is_file()
    # Settings: only an administrator sets them, bounds are enforced in the API and in the database.
    assert tenant_a.get("/admin/retention", role="viewer").json()["events_days"] is None
    put = lambda body, role="tenant_admin": tenant_a.client.put("/api/v1/admin/retention", headers=tenant_a.h(role), json=body)  # noqa: E731
    assert put({"events_days": 90}, role="analyst").status_code == 403
    assert put({"events_days": 5}).status_code == 422 and put({"quarantine_resolved_days": 1}).status_code == 422
    assert put({"events_days": 90, "delete_now": True}).status_code == 422
    with pytest.raises(DBAPIError), tenant_a.conn() as c:
        execute(c, "INSERT INTO retention_settings (tenant_id, events_days) VALUES (:t, 1)", t=tenant_a.id)
    with pytest.raises(ValueError), tenant_a.conn() as c:
        set_settings(c, tenant_a.id, None, {"exports_days": 3})
    saved = put({"events_days": 90, "exports_days": 365, "quarantine_resolved_days": 30}).json()
    assert (saved["events_days"], saved["exports_days"], saved["quarantine_resolved_days"], saved["version"]) == (90, 365, 30, 1)
    assert saved["minimum_days"] == {"events_days": 30, "exports_days": 30, "quarantine_resolved_days": 7}
    assert tenant_b.get("/admin/retention").json()["events_days"] is None                          # per tenant
    # Fresh data: nothing is due.
    assert tenant_a.get("/admin/retention/preview", role="analyst").status_code == 403
    fresh = tenant_a.get("/admin/retention/preview", role="tenant_admin").json()
    assert [fresh["kinds"][k]["due"] for k in ("events", "exports", "quarantine")] == [0, 0, 0] and "files" not in fresh
    # 100 days on: events and the resolved quarantine record are past their periods, the export is not.
    _age(tenant_a, 100)
    _age(tenant_b, 100)
    before, other_before = _counts(tenant_a), _counts(tenant_b)
    preview = tenant_a.get("/admin/retention/preview", role="tenant_admin").json()
    unlinked = before["events"] - before["alert_events"]
    assert preview["applied"] is False and preview["kinds"]["events"]["due"] == unlinked > 0
    assert preview["kinds"]["events"]["kept_as_alert_evidence"] == before["alert_events"]
    assert (preview["kinds"]["exports"]["due"], preview["kinds"]["quarantine"]["due"]) == (0, 1)
    assert _counts(tenant_a) == before                                                             # a preview deletes nothing
    with tenant_a.conn() as c:
        report = run_retention(c, tenant_a.id, apply=True, batch=3)                                # small batches: still complete
    assert report["kinds"]["events"]["deleted"] == unlinked and report["kinds"]["quarantine"]["deleted"] == 1
    assert report["kinds"]["exports"]["deleted"] == 0 and report["files"] == []
    after = _counts(tenant_a)
    assert after["events"] == before["alert_events"] == after["alert_events"] and after["alerts"] == before["alerts"]
    assert after["quarantine"] == before["quarantine"] - 1 and after["exports"] == 1
    assert after["audit_log"] == before["audit_log"] + 1                                           # the run is recorded, nothing removed
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT events FROM tenant_counters") == after["events"]                  # the counter followed
        assert [r["resolved"] for r in rows(c, "SELECT resolved FROM quarantine")] == [False]      # unresolved is never deleted
        run = rows(c, "SELECT reason, actor_id FROM audit_log WHERE action = 'retention.run'")
        assert f"'events': {unlinked}" in run[0]["reason"] and "'quarantine': 1" in run[0]["reason"] and run[0]["actor_id"] is None
        assert run_retention(c, tenant_a.id, apply=True)["kinds"]["events"]["deleted"] == 0        # nothing left: no second entry
        assert scalar(c, "SELECT count(*) FROM audit_log WHERE action = 'retention.run'") == 1
    # The alert, its evidence and the incident still read correctly.
    detail = tenant_a.get(f"/alerts/{alert_ids[0]}").json()
    assert detail["id"] == alert_ids[0] and tenant_a.get(f"/incidents/{inc['id']}").status_code == 200
    # The other tenant has no periods: untouched, although its data is just as old.
    assert _counts(tenant_b) == other_before
    # 400 days on: the export is due. Its row goes in the transaction, its file only after the commit.
    _age(tenant_a, 400)
    with tenant_a.conn() as c:
        report = run_retention(c, tenant_a.id, apply=True, now=datetime.now(UTC) + timedelta(seconds=1))
        assert report["kinds"]["exports"]["deleted"] == 1 and report["files"] == [str(path)] and path.is_file()
    outside = tmp_path / "keep.zip"
    outside.write_text("not ours")
    report["files"].append(str(outside))                                                           # a path outside the export directory
    assert remove_files(report, get_settings().artifacts_dir, tenant_a.id) == 1
    assert not path.exists() and outside.exists() and "files" not in report
    assert (report["kinds"]["exports"]["files_removed"], report["kinds"]["exports"]["files_skipped"]) == (1, 1)
    assert tenant_a.get(f"/exports/{export['id']}/download").status_code == 404


def test_cli_is_a_dry_run_unless_told_to_apply(tenant_a, tenant_b, capsys):
    from scripts.retention import main
    tenant_a.seed()
    with tenant_a.conn() as c:
        set_settings(c, tenant_a.id, None, {"events_days": 30})
    _age(tenant_a, 60)
    before = _counts(tenant_a)
    assert main(["--tenant", tenant_a.slug]) == 0
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert out["tenant"] == tenant_a.slug and out["applied"] is False and out["kinds"]["events"]["due"] > 0
    assert _counts(tenant_a) == before
    assert main(["--tenant", tenant_a.slug, "--apply"]) == 0
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert out["applied"] is True and out["kinds"]["events"]["deleted"] == before["events"] - before["alert_events"]
    assert _counts(tenant_a)["events"] == before["alert_events"]
    assert main(["--tenant", "no-such-tenant"]) == 1
    capsys.readouterr()
    assert main([]) == 0                                                # every tenant; those without periods report "kept"
    lines = [json.loads(x) for x in capsys.readouterr().out.strip().splitlines()]
    mine = next(x for x in lines if x["tenant"] == tenant_b.slug)
    assert mine["kinds"]["events"]["enabled"] is False


def test_legal_hold_stops_every_deletion(tenant_a, tenant_b, engines):
    from packages.core.provision import reset_demo_tenant
    tenant_a.seed()
    _age(tenant_a, 4000)
    periods = {"events_days": 30, "exports_days": 30, "quarantine_resolved_days": 7}
    assert tenant_a.client.put("/api/v1/admin/retention", headers=tenant_a.h("tenant_admin"), json=periods).status_code == 200
    before = _counts(tenant_a)
    hold = lambda body, role="tenant_admin", t=tenant_a: t.client.put(  # noqa: E731
        "/api/v1/admin/retention/legal-hold", headers=t.h(role), json=body)
    place = {"active": True, "reason": "Synthetic matter 2026-001: preserve everything."}
    assert hold(place, role="analyst").status_code == 403
    assert hold({"active": True, "reason": "short"}).status_code == 422                    # a reason is required
    assert hold({"active": False, "reason": "Nothing to release here."}).status_code == 409
    r = hold(place)
    assert r.status_code == 200 and r.json()["legal_hold"] is True and r.json()["legal_hold_reason"] == place["reason"]
    assert r.json()["events_days"] == 30                                                   # the periods are kept for later
    assert hold(place).status_code == 409                                                  # already in place
    assert tenant_b.get("/admin/retention").json()["legal_hold"] is False                  # per tenant
    preview = tenant_a.get("/admin/retention/preview", role="tenant_admin").json()
    assert preview["legal_hold"] is True and preview["kinds"]["events"]["due"] > 0 and "nothing will be deleted" in preview["note"]
    with tenant_a.conn() as c:
        report = run_retention(c, tenant_a.id, apply=True)                                 # asked to delete: refuses
    assert report["applied"] is False and report["note"] == "legal hold: nothing was deleted" and report["files"] == []
    assert all(k["deleted"] == 0 for k in report["kinds"].values())
    after = _counts(tenant_a)
    assert {k: after[k] for k in after if k != "audit_log"} == {k: before[k] for k in before if k != "audit_log"}
    # The scheduler does not queue a held tenant, and a message queued earlier deletes nothing either.
    from workers.outbox import schedule_retention, scheduled_retention
    schedule_retention(engines[1])
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM outbox WHERE topic = 'retention.run'") == 0
        assert callable(scheduled_retention(c, tenant_a.id))
        assert scalar(c, "SELECT last_run_at FROM retention_settings") is None
    assert _counts(tenant_a)["events"] == before["events"]
    # A demo reset is a deletion too.
    with pytest.raises(RuntimeError, match="legal hold"):
        reset_demo_tenant(engines[0], tenant_a.slug)
    assert _counts(tenant_a)["events"] == before["events"]
    # Releasing needs a reason as well, and is audited; after that the periods apply again.
    assert hold({"active": False, "reason": "no"}).status_code == 422
    released = hold({"active": False, "reason": "Synthetic matter 2026-001 closed."}).json()
    assert released["legal_hold"] is False and released["legal_hold_reason"] is None
    with tenant_a.conn() as c:
        log = rows(c, "SELECT reason FROM audit_log WHERE action = 'retention.legal_hold' ORDER BY seq")
        assert [x["reason"] for x in log] == [place["reason"], "Synthetic matter 2026-001 closed."]
        report = run_retention(c, tenant_a.id, apply=True)
    assert report["applied"] is True and report["legal_hold"] is False and report["kinds"]["events"]["deleted"] > 0
    with pytest.raises(DBAPIError):                                                        # the database refuses a hold without a reason
        with tenant_a.conn() as c:
            execute(c, "UPDATE retention_settings SET legal_hold = true, legal_hold_reason = NULL")


def test_worker_schedules_retention_once_a_day_per_tenant(tenant_a, tenant_b, engines):
    from workers.outbox import run_once, schedule_retention
    tenant_a.seed()
    tenant_b.seed()
    alert_ids = [a["id"] for a in tenant_a.get("/alerts").json()["items"]]
    inc = tenant_a.post("/incidents", {"title": "scheduled retention", "severity": "low", "alert_ids": alert_ids}).json()
    export = tenant_a.post("/exports", {"incident_id": inc["id"]}).json()
    with tenant_a.conn() as c:
        path = Path(scalar(c, "SELECT path FROM exports WHERE id = CAST(:i AS uuid)", i=export["id"]))
    tenant_a.drain()
    _age(tenant_a, 4000)
    _age(tenant_b, 4000)
    before, other = _counts(tenant_a), _counts(tenant_b)

    def pending(t):
        with t.conn() as c:
            return scalar(c, "SELECT count(*) FROM outbox WHERE topic = 'retention.run' AND status = 'pending'")

    schedule_retention(engines[1])
    assert pending(tenant_a) == 0 and pending(tenant_b) == 0                               # no period: nothing to schedule
    with tenant_a.conn() as c:
        set_settings(c, tenant_a.id, None, {"events_days": 30, "exports_days": 30, "quarantine_resolved_days": None})
    assert schedule_retention(engines[1]) >= 1
    assert pending(tenant_a) == 1 and pending(tenant_b) == 0
    schedule_retention(engines[1])                                                         # another worker, a moment later
    assert pending(tenant_a) == 1
    assert path.is_file()
    while run_once(engines[1]):
        pass
    after = _counts(tenant_a)
    assert after["events"] == before["alert_events"] < before["events"] and after["exports"] == 0
    assert not path.exists()                                                               # removed after the commit
    assert _counts(tenant_b) == other
    view = tenant_a.get("/admin/retention").json()
    assert view["last_run_at"] and view["last_run"]["deleted"]["events"] == before["events"] - before["alert_events"]
    assert view["last_run"]["deleted"]["exports"] == 1 and view["schedule"] == "off" and "does not schedule" in view["schedule_note"]
    schedule_retention(engines[1])                                                         # same day: not again
    assert pending(tenant_a) == 0
    assert schedule_retention(engines[1], interval_seconds=0) >= 1 and pending(tenant_a) == 1      # the interval has passed
    assert get_settings().retention_schedule == "off"                                      # the worker schedules nothing unless told to


def test_a_legal_hold_waits_for_a_run_that_is_deleting_and_the_next_run_sees_it(tenant_a):
    """Without the lock a hold was confirmed ("the job deletes nothing") while a run that had started went on deleting."""
    import threading

    from packages.core.db import tenant_conn
    from packages.core.retention import set_legal_hold
    tenant_a.seed()
    with tenant_a.conn() as c:
        set_settings(c, tenant_a.id, None, {"events_days": 30})
    _age(tenant_a, 400)
    placed = threading.Event()

    def hold():
        with tenant_conn(tenant_a.app, tenant_a.id) as c:
            set_legal_hold(c, tenant_a.id, None, True, "litigation hold placed during a run (test)")
        placed.set()

    t = threading.Thread(target=hold)
    with tenant_conn(tenant_a.app, tenant_a.id) as c:
        report = run_retention(c, tenant_a.id, apply=True)                   # the run's transaction is still open
        assert report["applied"] and report["kinds"]["events"]["deleted"] > 0
        t.start()
        assert not placed.wait(1.0)                                         # the hold is not confirmed while the run goes on
    t.join(10)
    assert placed.is_set()
    with tenant_a.conn() as c:                                              # and the next run deletes nothing
        again = run_retention(c, tenant_a.id, apply=True)
    assert again["legal_hold"] is True and again["applied"] is False
    # A dry run takes no lock: a preview never makes a hold wait.
    with tenant_conn(tenant_a.app, tenant_a.id) as c:
        run_retention(c, tenant_a.id, apply=False)
        with tenant_conn(tenant_a.app, tenant_a.id) as c2:
            set_legal_hold(c2, tenant_a.id, None, False, "released while a preview was open (test)")
