"""Transactional outbox. Messages are written in the same transaction as the domain change."""
from typing import Any

from sqlalchemy import Connection

from packages.core.db import execute, jdump


def enqueue(conn: Connection, tenant_id: str, topic: str, payload: dict[str, Any] | None = None,
            dedup_key: str | None = None) -> None:
    """Enqueue a message. With ``dedup_key`` an identical not-yet-claimed message is coalesced."""
    execute(
        conn,
        """INSERT INTO outbox (tenant_id, topic, payload, dedup_key)
           VALUES (:t, :topic, CAST(:p AS jsonb), :d)
           ON CONFLICT (tenant_id, dedup_key) WHERE status = 'pending' DO NOTHING""",
        t=str(tenant_id), topic=topic, p=jdump(payload or {}), d=dedup_key,
    )
