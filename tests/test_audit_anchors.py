"""Audit anchors: a rewritten or shortened audit log still verifies as a chain, but no longer matches its anchors."""
import json

from apps.api.settings import DEV_ANCHOR_KEY, Settings, get_settings
from packages.core import audit as audit_mod
from packages.core.anchors import ANCHOR_VERSION, anchor_all, anchor_path, verify_anchors, write_anchor
from packages.core.audit import audit, verify_chain
from packages.core.db import execute, rows, scalar, tenant_conn

KEY = "k" * 40


def _entries(t, n, start=0):
    with t.conn() as c:
        for i in range(start, start + n):
            audit(c, tenant_id=t.id, actor_id=None, action="test.anchor", object_type="test", object_id=str(i), reason=f"entry {i}")


def _owner(t):
    """The table owner: what someone with database access could do. Where the owner is a superuser (CI)
    row-level security does not apply to it, so every statement below names the tenant itself."""
    return tenant_conn(t.admin, t.id)


def _rewrite_from_first(t):
    """Change the first entry's reason and recompute every hash after it, so the chain verifies again."""
    with _owner(t) as c:
        prev = audit_mod.GENESIS
        for r in rows(c, "SELECT * FROM audit_log WHERE tenant_id = :t ORDER BY seq", t=t.id):
            reason = "rewritten" if prev == audit_mod.GENESIS else r["reason"]
            body = {"tenant_id": str(r["tenant_id"]), "actor_id": str(r["actor_id"]) if r["actor_id"] else None,
                    "action": r["action"], "object_type": r["object_type"], "object_id": r["object_id"],
                    "decision": r["decision"], "reason": reason, "policy_version": r["policy_version"],
                    "before_hash": r["before_hash"], "after_hash": r["after_hash"], "evidence_refs": r["evidence_refs"],
                    "correlation_id": r["correlation_id"], "at": r["at"].isoformat()}
            h = audit_mod._entry_hash(prev, body)
            execute(c, "UPDATE audit_log SET reason = :r, prev_hash = :p, entry_hash = :h WHERE seq = :s", r=reason, p=prev, h=h, s=r["seq"])
            prev = h


def test_anchor_is_written_once_per_head_and_matches_an_untouched_log(tenant_a, tmp_path):
    with tenant_a.conn() as c:
        assert write_anchor(c, tenant_a.id, tmp_path, KEY) == {"written": False, "reason": "empty_log"}
        none = verify_anchors(c, tenant_a.id, tmp_path, KEY)
    assert none["anchors"] == 0 and none["ok"] is None                     # no anchor is not a pass
    assert not anchor_path(tmp_path, tenant_a.id).exists()

    _entries(tenant_a, 3)
    with tenant_a.conn() as c:
        before = scalar(c, "SELECT count(*) FROM audit_log")
        first = write_anchor(c, tenant_a.id, tmp_path, KEY)
        again = write_anchor(c, tenant_a.id, tmp_path, KEY)
        assert scalar(c, "SELECT count(*) FROM audit_log") == before == 3   # anchoring writes nothing to the database
    assert first["written"] and first["entries"] == 3 and again == {"written": False, "reason": "unchanged", "seq": first["seq"]}
    _entries(tenant_a, 2, start=3)
    with tenant_a.conn() as c:
        assert write_anchor(c, tenant_a.id, tmp_path, KEY)["entries"] == 5
    _entries(tenant_a, 1, start=5)                                         # written after the latest anchor

    lines = anchor_path(tmp_path, tenant_a.id).read_text().splitlines()
    assert len(lines) == 2
    rec = json.loads(lines[1])
    assert rec["v"] == ANCHOR_VERSION and rec["tenant_id"] == tenant_a.id and rec["prev"] != audit_mod.GENESIS
    assert set(rec) == {"v", "tenant_id", "seq", "entries", "entry_hash", "anchored_at", "prev", "sig"}   # no log content
    with tenant_a.conn() as c:
        ok = verify_anchors(c, tenant_a.id, tmp_path, KEY)
        unsigned = verify_anchors(c, tenant_a.id, tmp_path, None)
        wrong_key = verify_anchors(c, tenant_a.id, tmp_path, "z" * 40)
    assert ok["ok"] is True and ok["anchors"] == 2 and ok["latest"]["entries"] == 5 and ok["entries_after_latest"] == 1
    assert ok["signatures_checked"] and unsigned["ok"] is True and unsigned["signatures_checked"] is False
    assert wrong_key["ok"] is False and {p["problem"] for p in wrong_key["problems"]} == {"signature_invalid"}


def test_a_rewritten_log_passes_the_chain_check_and_fails_the_anchor_check(tenant_a, tmp_path):
    _entries(tenant_a, 4)
    with tenant_a.conn() as c:
        write_anchor(c, tenant_a.id, tmp_path, KEY)
    _rewrite_from_first(tenant_a)
    with tenant_a.conn() as c:
        assert verify_chain(c)["ok"] is True                               # the chain alone does not notice
        out = verify_anchors(c, tenant_a.id, tmp_path, KEY)
    assert out["ok"] is False and [p["problem"] for p in out["problems"]] == ["entry_changed"]


def test_a_shortened_log_and_a_removed_entry_fail_the_anchor_check(tenant_a, tenant_b, tmp_path):
    _entries(tenant_a, 4)
    _entries(tenant_b, 4)
    for t in (tenant_a, tenant_b):
        with t.conn() as c:
            write_anchor(c, t.id, tmp_path, KEY)
    with _owner(tenant_a) as c:                                            # cut the last two entries off
        execute(c, "DELETE FROM audit_log WHERE seq IN (SELECT seq FROM audit_log WHERE tenant_id = :t ORDER BY seq DESC LIMIT 2)", t=tenant_a.id)
    with tenant_a.conn() as c:
        assert verify_chain(c)["ok"] is True
        out = verify_anchors(c, tenant_a.id, tmp_path, KEY)
    assert out["ok"] is False and [p["problem"] for p in out["problems"]] == ["entry_missing"]

    with _owner(tenant_b) as c:                                            # remove one from the middle
        execute(c, "DELETE FROM audit_log WHERE seq = (SELECT seq FROM audit_log WHERE tenant_id = :t ORDER BY seq OFFSET 1 LIMIT 1)", t=tenant_b.id)
    with tenant_b.conn() as c:
        out = verify_anchors(c, tenant_b.id, tmp_path, KEY)
    with _owner(tenant_b) as c:
        # The restore drill checks every tenant's chain in this database; do not leave a broken one behind.
        execute(c, "DELETE FROM audit_log WHERE tenant_id = :t", t=tenant_b.id)
    assert out["ok"] is False and {p["problem"] for p in out["problems"]} == {"entries_before_differ", "chain_broken"}


def test_an_edited_anchor_file_is_reported(tenant_a, tmp_path):
    for start in (0, 2, 4):
        _entries(tenant_a, 2, start=start)
        with tenant_a.conn() as c:
            write_anchor(c, tenant_a.id, tmp_path, KEY)
    path = anchor_path(tmp_path, tenant_a.id)
    lines = path.read_text().splitlines()

    def check(new_lines):
        path.write_text("\n".join(new_lines) + "\n")
        with tenant_a.conn() as c:
            return verify_anchors(c, tenant_a.id, tmp_path, KEY)

    assert check(lines)["ok"] is True
    assert [p["problem"] for p in check([lines[0], lines[2]])["problems"]] == ["anchor_file_edited"]      # middle line removed
    forged = json.loads(lines[1]) | {"entries": 99}
    assert "signature_invalid" in [p["problem"] for p in check([lines[0], json.dumps(forged), lines[2]])["problems"]]
    assert "unreadable" in [p["problem"] for p in check([lines[0], "{not json", lines[2]])["problems"]]
    # What the file alone cannot show: its own last line removed. Documented, and asserted so it stays known.
    tail_cut = check(lines[:2])
    assert tail_cut["ok"] is True and tail_cut["entries_after_latest"] == 2


def test_anchor_job_covers_every_tenant_in_its_own_file_and_the_api_only_reads(tenant_a, tenant_b, tmp_path, monkeypatch):
    _entries(tenant_a, 2)
    _entries(tenant_b, 3)
    counts = anchor_all(tenant_a.app, tmp_path, KEY)
    assert counts["failed"] == 0 and counts["written"] >= 2 and counts["tenants"] == counts["written"] + counts["unchanged"] + counts["empty"]
    a, b = (json.loads(anchor_path(tmp_path, t.id).read_text().splitlines()[-1]) for t in (tenant_a, tenant_b))
    assert (a["tenant_id"], a["entries"], b["tenant_id"], b["entries"]) == (tenant_a.id, 2, tenant_b.id, 3)
    assert anchor_all(tenant_a.app, tmp_path, KEY)["written"] == 0         # nothing moved, nothing appended

    # Another tenant's anchor file does not verify as this tenant's.
    anchor_path(tmp_path, tenant_a.id).write_text(anchor_path(tmp_path, tenant_b.id).read_text())
    with tenant_a.conn() as c:
        assert "other_tenant" in [p["problem"] for p in verify_anchors(c, tenant_a.id, tmp_path, KEY)["problems"]]

    s = get_settings()
    assert s.audit_anchor_dir == ""                                        # off unless the operator sets a directory
    off = tenant_b.get("/audit/anchors", role="auditor")
    assert off.status_code == 200 and off.json()["configured"] is False and off.json()["ok"] is None
    monkeypatch.setattr(s, "audit_anchor_dir", str(tmp_path))
    monkeypatch.setattr(s, "audit_anchor_key", KEY)
    size = anchor_path(tmp_path, tenant_b.id).stat().st_size
    on = tenant_b.get("/audit/anchors", role="auditor").json()
    # The dev login for the request above added audit entries after the anchor; they are counted, not hidden.
    assert on["configured"] and on["ok"] is True and on["anchors"] == 1 and on["latest"]["entries"] == 3 and on["entries_after_latest"] >= 0
    assert anchor_path(tmp_path, tenant_b.id).stat().st_size == size       # the request wrote no anchor
    assert tenant_b.get("/audit/anchors", role="viewer").status_code == 403


def test_production_refuses_anchoring_with_a_placeholder_or_shared_key():
    base = dict(env="production", jwt_secret="x" * 40, export_signing_key="y" * 40, dev_auth_enabled=False,
                database_url="postgresql+psycopg://a:b@h/d", database_admin_url="postgresql+psycopg://a:b@h/d",
                neo4j_password="n" * 20, neo4j_uri="bolt+s://h:7687")
    assert Settings(**base).production_problems() == []                    # anchoring off: no key needed
    assert any("ANCHOR_KEY" in p for p in Settings(**base, audit_anchor_dir="/mnt/a", audit_anchor_key=DEV_ANCHOR_KEY).production_problems())
    assert any("must differ" in p for p in Settings(**base, audit_anchor_dir="/mnt/a", audit_anchor_key="y" * 40).production_problems())
    assert Settings(**base, audit_anchor_dir="/mnt/a", audit_anchor_key="q" * 40).production_problems() == []


def test_worker_writes_anchors_on_its_interval_and_the_script_reports_what_it_checked(tenant_a, tmp_path, monkeypatch, capsys):
    import threading
    import time

    from scripts import audit_anchor
    from workers.outbox import run_forever
    _entries(tenant_a, 2)
    stop = threading.Event()
    th = threading.Thread(target=run_forever, args=(tenant_a.app, stop), kwargs={"interval": 0.05, "anchors": (str(tmp_path), KEY, 3600)})
    th.start()
    try:
        deadline = time.monotonic() + 20
        while not anchor_path(tmp_path, tenant_a.id).exists() and time.monotonic() < deadline:
            time.sleep(0.05)
    finally:
        stop.set()
        th.join(10)
    assert len(anchor_path(tmp_path, tenant_a.id).read_text().splitlines()) == 1          # once, not on every loop

    s = get_settings()
    monkeypatch.setattr(s, "audit_anchor_key", KEY)
    assert audit_anchor.main(["verify"]) == 1 and "no anchor directory" in capsys.readouterr().out
    assert audit_anchor.main(["verify", "--dir", str(tmp_path), "--tenant", tenant_a.slug]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True
    assert audit_anchor.main(["verify", "--dir", str(tmp_path), "--tenant", tenant_a.slug, "--no-key"]) == 2   # HMACs not checked
    capsys.readouterr()
    empty = tmp_path / "elsewhere"
    assert audit_anchor.main(["verify", "--dir", str(empty), "--tenant", tenant_a.slug]) == 2   # nothing to check is not a pass
    capsys.readouterr()
    _entries(tenant_a, 1, start=2)
    assert audit_anchor.main(["write", "--dir", str(tmp_path), "--tenant", tenant_a.slug]) == 0
    assert json.loads(capsys.readouterr().out)["written"] is True
    with _owner(tenant_a) as c:
        execute(c, "DELETE FROM audit_log WHERE seq = (SELECT max(seq) FROM audit_log WHERE tenant_id = :t)", t=tenant_a.id)
    assert audit_anchor.main(["verify", "--dir", str(tmp_path), "--tenant", tenant_a.slug]) == 1
    assert "entry_missing" in capsys.readouterr().out


def test_a_partial_chain_check_is_not_a_pass_and_continuing_it_checks_every_link(tenant_a, tenant_b, monkeypatch):
    from apps.api.routes import operations
    _entries(tenant_a, 7)
    _entries(tenant_b, 2)
    monkeypatch.setattr(audit_mod, "VERIFY_BATCH", 2)                      # several batches, whatever the limit
    with tenant_a.conn() as c:
        seqs = [r["seq"] for r in rows(c, "SELECT seq FROM audit_log ORDER BY seq")]
        whole = verify_chain(c)
        assert whole == {"ok": True, "entries": 7, "broken_at_seq": None, "complete": True, "through_seq": seqs[-1], "next_after_seq": None}
        assert verify_chain(c, limit=7)["ok"] is True and verify_chain(c, limit=8)["complete"] is True   # exactly at the limit is complete
        part = verify_chain(c, limit=3)
        assert part == {"ok": None, "entries": 3, "broken_at_seq": None, "complete": False, "through_seq": seqs[2], "next_after_seq": seqs[2]}
        rest = verify_chain(c, after_seq=part["next_after_seq"], limit=10)
        assert rest["ok"] is True and rest["entries"] == 4 and rest["through_seq"] == seqs[-1]
    # Through the API: the window bounds a request, the reply says it is not complete, and following it ends in a verdict.
    monkeypatch.setattr(operations, "AUDIT_VERIFY_WINDOW", 3)
    first = tenant_a.get("/audit/verify", role="auditor").json()
    assert first["ok"] is None and first["complete"] is False and first["entries"] == 3 and first["window"] == 3 and not first["continued"]
    total, nxt, last = first["entries"], first["next_after_seq"], first
    while nxt is not None:
        last = tenant_a.get("/audit/verify", role="auditor", params={"after_seq": nxt}).json()
        total, nxt = total + last["entries"], last["next_after_seq"]
    # The last window reaches the end without a break, but a continued reply is never a pass by itself: only the
    # caller that followed every window from the start may conclude one.
    assert last["ok"] is None and last["ok_after_seq"] is True and last["complete"] is True and last["continued"] and total >= 7
    # Why: an entry changed in place before the given sequence is not seen by a call that starts after it.
    with tenant_a.conn() as c:
        seqs_now = [r["seq"] for r in rows(c, "SELECT seq FROM audit_log ORDER BY seq")]
    with _owner(tenant_a) as c:
        was = scalar(c, "SELECT reason FROM audit_log WHERE seq = :s", s=seqs_now[1])
        execute(c, "UPDATE audit_log SET reason = 'changed afterwards' WHERE seq = :s", s=seqs_now[1])
    tail = tenant_a.get("/audit/verify", role="auditor", params={"after_seq": seqs_now[-1]}).json()
    assert tail["ok"] is None and tail["entries"] == 0
    assert tenant_a.get("/audit/verify", role="auditor").json()["broken_at_seq"] == seqs_now[1]
    with _owner(tenant_a) as c:        # put it back: the rest of this test, and the restore drill, read this chain
        execute(c, "UPDATE audit_log SET reason = :r WHERE seq = :s", r=was, s=seqs_now[1])
    # A sequence that is not this tenant's cannot be continued from, and another tenant's entry is not readable that way.
    with tenant_b.conn() as c:
        other = scalar(c, "SELECT min(seq) FROM audit_log")
    assert tenant_a.get("/audit/verify", role="auditor", params={"after_seq": other}).status_code == 422
    assert tenant_a.get("/audit/verify", role="auditor", params={"after_seq": -1}).status_code == 422
    assert tenant_a.get("/audit/verify", role="viewer").status_code == 403

    # An entry changed after the part already checked is found by the continuation; one changed inside it by the first call.
    with _owner(tenant_a) as c:
        execute(c, "UPDATE audit_log SET reason = 'changed' WHERE seq = :s AND tenant_id = :t", s=seqs[5], t=tenant_a.id)
    with tenant_a.conn() as c:
        assert verify_chain(c, limit=3)["ok"] is None
        broken = verify_chain(c, after_seq=seqs[2], limit=10)
        assert broken["ok"] is False and broken["broken_at_seq"] == seqs[5] and broken["entries"] == 2 and not broken["complete"]
        assert verify_chain(c)["broken_at_seq"] == seqs[5]
    with _owner(tenant_a) as c:                                            # put it back: the restore drill checks every tenant's chain
        execute(c, "UPDATE audit_log SET reason = 'entry 5' WHERE seq = :s AND tenant_id = :t", s=seqs[5], t=tenant_a.id)
    with tenant_a.conn() as c:
        assert verify_chain(c)["ok"] is True


def test_anchor_check_with_a_bounded_chain_is_not_a_pass_and_still_reports_problems(tenant_a, tmp_path, monkeypatch):
    from apps.api.routes import operations
    _entries(tenant_a, 3)
    with tenant_a.conn() as c:
        write_anchor(c, tenant_a.id, tmp_path, KEY)
    _entries(tenant_a, 3, start=3)
    with tenant_a.conn() as c:
        whole = verify_anchors(c, tenant_a.id, tmp_path, KEY)
        part = verify_anchors(c, tenant_a.id, tmp_path, KEY, chain_limit=4)
        exact = verify_anchors(c, tenant_a.id, tmp_path, KEY, chain_limit=6)
    assert whole["ok"] is True and whole["entries_after_latest"] == 3 and whole["latest"]["entries"] == 3
    assert part["ok"] is None and part["problems"] == [] and part["chain"]["complete"] is False and part["chain"]["entries"] == 4
    assert part["latest"] == whole["latest"] and part["entries_after_latest"] == 3 and exact["ok"] is True
    # Through the API the chain part is bounded by the same window as GET /audit/verify.
    monkeypatch.setattr(operations, "AUDIT_VERIFY_WINDOW", 2)
    app_settings = Settings(audit_anchor_dir=str(tmp_path), audit_anchor_key=KEY)
    tenant_a.client.app.dependency_overrides[get_settings] = lambda: app_settings
    try:
        got = tenant_a.get("/audit/anchors", role="auditor").json()
    finally:
        tenant_a.client.app.dependency_overrides.pop(get_settings, None)
    assert got["configured"] and got["ok"] is None and got["anchors"] == 1 and got["chain"]["entries"] == 2
    # A problem is reported whatever the bound left unchecked, and an anchor whose sequence is not a number is one.
    _rewrite_from_first(tenant_a)
    path = anchor_path(tmp_path, tenant_a.id)
    path.write_text(path.read_text() + json.dumps({"v": ANCHOR_VERSION, "tenant_id": tenant_a.id, "seq": [1], "entries": 1,
                                                   "entry_hash": "x", "anchored_at": "t", "prev": "p", "sig": "s"}) + "\n")
    with tenant_a.conn() as c:
        bad = verify_anchors(c, tenant_a.id, tmp_path, None, chain_limit=1)
    kinds = [p["problem"] for p in bad["problems"]]
    assert bad["ok"] is False and "entry_changed" in kinds and "out_of_order" in kinds and "entry_missing" in kinds
