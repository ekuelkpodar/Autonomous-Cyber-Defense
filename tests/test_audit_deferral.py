"""Audit entries of a request are held and appended together just before the commit (owner decision of 2026-12-29).
The chain, the order and "an entry exists only if its request committed" must hold exactly as before."""
import threading

import pytest
from sqlalchemy import text

from packages.core import audit as A
from packages.core.audit import audit, audit_many, verify_chain
from packages.core.db import rows, scalar, tenant_conn

pytestmark = pytest.mark.security
N = "SELECT count(*) FROM audit_log WHERE action LIKE 'test.%'"
ENTRY = {"actor_id": None, "object_type": "test"}


def entries(t):
    with t.conn() as c:
        return [(r["action"], r["reason"]) for r in rows(c, "SELECT action, reason FROM audit_log WHERE action LIKE 'test.%' ORDER BY seq")]


def test_held_entries_are_written_in_order_before_the_commit_and_the_chain_verifies(tenant_a, engines):
    _admin, app = engines
    with tenant_conn(app, tenant_a.id, defer_audit=True) as c:
        first = audit(c, tenant_id=tenant_a.id, action="test.one", **ENTRY)
        audit_many(c, tenant_a.id, [{"action": "test.two", **ENTRY}, {"action": "test.three", **ENTRY}])
        audit(c, tenant_id=tenant_a.id, action="test.four", **ENTRY)
        assert scalar(c, N) == 0                                                   # held: nothing is in the log yet
        assert scalar(c, "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND pid = pg_backend_pid()") == 0
    assert [a for a, _ in entries(tenant_a)] == ["test.one", "test.two", "test.three", "test.four"]
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT action FROM audit_log WHERE id = CAST(:i AS uuid)", i=first) == "test.one"    # the id given at once is the row's
        assert verify_chain(c)["ok"] is True
        assert len({r["at"] for r in rows(c, "SELECT at FROM audit_log WHERE action LIKE 'test.%'")}) == 1   # one time: when they were written


def test_a_rollback_writes_nothing_and_a_rolled_back_savepoint_drops_only_its_own_entries(tenant_a, engines):
    _admin, app = engines
    with pytest.raises(ZeroDivisionError), tenant_conn(app, tenant_a.id, defer_audit=True) as c:
        audit(c, tenant_id=tenant_a.id, action="test.lost", **ENTRY)
        raise ZeroDivisionError
    assert entries(tenant_a) == []
    with tenant_conn(app, tenant_a.id, defer_audit=True) as c:
        audit(c, tenant_id=tenant_a.id, action="test.kept", reason="before", **ENTRY)
        with c.begin_nested() as sp:
            audit(c, tenant_id=tenant_a.id, action="test.dropped", **ENTRY)
            sp.rollback()
        with c.begin_nested():
            audit(c, tenant_id=tenant_a.id, action="test.kept", reason="inside a kept savepoint", **ENTRY)
        try:
            with c.begin_nested():
                audit(c, tenant_id=tenant_a.id, action="test.dropped", **ENTRY)
                raise ValueError
        except ValueError:
            pass
        with c.begin_nested():                                                    # nested: the inner one rolls back, the outer one is kept
            audit(c, tenant_id=tenant_a.id, action="test.kept", reason="outer", **ENTRY)
            with c.begin_nested() as inner:
                audit(c, tenant_id=tenant_a.id, action="test.dropped", **ENTRY)
                inner.rollback()
            audit(c, tenant_id=tenant_a.id, action="test.kept", reason="outer, after the inner", **ENTRY)
        audit(c, tenant_id=tenant_a.id, action="test.kept", reason="after", **ENTRY)
    assert entries(tenant_a) == [("test.kept", "before"), ("test.kept", "inside a kept savepoint"), ("test.kept", "outer"),
                                 ("test.kept", "outer, after the inner"), ("test.kept", "after")]


def test_a_commit_with_entries_still_held_is_refused_and_the_next_user_of_the_connection_starts_clean(tenant_a, engines):
    _admin, app = engines
    with pytest.raises(RuntimeError, match="not written before the commit"), app.begin() as c:
        c.execute(text("SELECT set_config('app.tenant_id', :t, true)"), {"t": tenant_a.id})
        A.defer(c)                                                                  # held, and nobody flushes
        c.execute(text("INSERT INTO product_aliases (tenant_id, match_product, cpe_vendor, cpe_product) VALUES (:t, 'x', 'testonly', 'x')"),
                  {"t": tenant_a.id})
        audit(c, tenant_id=tenant_a.id, action="test.unflushed", **ENTRY)
    with tenant_a.conn() as c:
        assert scalar(c, N) == 0 and scalar(c, "SELECT count(*) FROM product_aliases WHERE cpe_vendor = 'testonly'") == 0   # the action did not commit either
    for _ in range(6):                                                              # no connection of the pool still holds or defers
        with tenant_a.conn() as c:
            assert A._PENDING not in c.info
            audit(c, tenant_id=tenant_a.id, action="test.direct", **ENTRY)
            assert scalar(c, N) >= 1                                                # written at once, as before, when not deferred


def test_a_reader_of_the_log_sees_the_requests_own_entries(tenant_a, engines):
    _admin, app = engines
    with tenant_conn(app, tenant_a.id, defer_audit=True) as c:
        audit(c, tenant_id=tenant_a.id, action="test.read", **ENTRY)
        out = verify_chain(c)
        assert out["ok"] is True and scalar(c, N) == 1
        audit(c, tenant_id=tenant_a.id, action="test.read", reason="after the read", **ENTRY)
    assert len(entries(tenant_a)) == 2


def test_requests_at_once_on_one_tenant_leave_one_unbroken_chain(tenant_a, engines):
    _admin, app = engines
    errors: list[BaseException] = []

    def work(k: int) -> None:
        try:
            for i in range(15):
                with tenant_conn(app, tenant_a.id, defer_audit=True) as c:
                    audit(c, tenant_id=tenant_a.id, action="test.a", reason=f"{k}:{i}", **ENTRY)
                    audit(c, tenant_id=tenant_a.id, action="test.b", reason=f"{k}:{i}", **ENTRY)
        except BaseException as e:  # noqa: BLE001 - reported below
            errors.append(e)

    threads = [threading.Thread(target=work, args=(k,)) for k in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert errors == []
    got = entries(tenant_a)
    assert len(got) == 180
    # A request's two entries are next to each other, in their order: no other request's entry comes between them.
    assert all(got[i][0] == "test.a" and got[i + 1] == ("test.b", got[i][1]) for i in range(0, 180, 2))
    with tenant_a.conn() as c:
        assert verify_chain(c)["ok"] is True
