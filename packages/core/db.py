"""Database access helpers.

All tenant data access goes through ``tenant_conn``, which opens a transaction as the
non-owner application role and sets ``app.tenant_id`` for PostgreSQL row-level security.
Without that setting every tenant table returns zero rows (fail closed).
"""
import json
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import date, datetime
from decimal import Decimal
from typing import Any
from uuid import UUID

from sqlalchemy import Connection, Engine, create_engine, text

_engines: dict[str, Engine] = {}


def get_engine(url: str) -> Engine:
    if url not in _engines:
        _engines[url] = create_engine(url, pool_pre_ping=True, pool_size=10, max_overflow=10)
    return _engines[url]


def _default(o: Any) -> Any:
    if isinstance(o, (datetime, date)):
        return o.isoformat()
    if isinstance(o, UUID):
        return str(o)
    if isinstance(o, Decimal):
        return float(o)
    raise TypeError(f"not JSON serializable: {type(o)}")


def jdump(value: Any) -> str:
    """Canonical JSON: sorted keys, no whitespace. Used for hashing and jsonb parameters."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=_default)


def plain(value: Any) -> Any:
    """Convert DB values (UUID, datetime, Decimal) to JSON-native types."""
    return json.loads(jdump(value))


@contextmanager
def tenant_conn(engine: Engine, tenant_id: str | UUID, defer_audit: bool = False) -> Iterator[Connection]:
    """One tenant-scoped transaction. With ``defer_audit`` (request paths) the audit entries made inside are held and
    appended in one step just before the commit, so the tenant's audit lock is held for that step only; see
    ``packages/core/audit.py``. Without it every entry is appended when it is made, as before."""
    from packages.core import audit as _audit  # noqa: I001, PLC0415 - imported here: audit imports this module
    with engine.begin() as conn:
        conn.execute(text("SELECT set_config('app.tenant_id', :t, true)"), {"t": str(tenant_id)})
        if not defer_audit:
            yield conn
            return
        _audit.defer(conn)
        try:
            yield conn
            _audit.flush(conn)
        finally:
            _audit.end_deferral(conn)


def rows(conn: Connection, sql: str, **params: Any) -> list[dict[str, Any]]:
    return [dict(r) for r in conn.execute(text(sql), params).mappings().all()]


def one(conn: Connection, sql: str, **params: Any) -> dict[str, Any] | None:
    r = conn.execute(text(sql), params).mappings().first()
    return dict(r) if r else None


def scalar(conn: Connection, sql: str, **params: Any) -> Any:
    return conn.execute(text(sql), params).scalar()


def execute(conn: Connection, sql: str, **params: Any) -> int:
    return conn.execute(text(sql), params).rowcount


def execute_many(conn: Connection, sql: str, param_sets: list[dict[str, Any]]) -> int:
    """Run one statement for many parameter sets in a single round trip. Returns total rowcount."""
    if not param_sets:
        return 0
    return conn.execute(text(sql), param_sets).rowcount
