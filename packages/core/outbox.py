"""Transactional outbox. Messages are written in the same transaction as the domain change."""
from typing import Any

from sqlalchemy import Connection

from packages.core import telemetry
from packages.core.db import execute, jdump
from packages.core.hashing import sha256_json


def enqueue(conn: Connection, tenant_id: str, topic: str, payload: dict[str, Any] | None = None,
            dedup_key: str | None = None) -> None:
    """Enqueue a message. With ``dedup_key`` an identical not-yet-claimed message is coalesced."""
    execute(
        conn,
        """INSERT INTO outbox (tenant_id, topic, payload, dedup_key, trace_context)
           VALUES (:t, :topic, CAST(:p AS jsonb), :d, :tc)
           ON CONFLICT (tenant_id, dedup_key) WHERE status = 'pending' DO NOTHING""",
        t=str(tenant_id), topic=topic, p=jdump(payload or {}), d=dedup_key, tc=telemetry.current_traceparent(),
    )


MAX_SCOPED_ASSETS = 500


def enqueue_for_assets(conn: Connection, tenant_id: str, topic: str, asset_ids: Any) -> None:
    """Enqueue work limited to some assets, so its cost follows the size of the change. The same
    set queued twice is coalesced; a different set is a different message. A very large set, or an
    unknown one, falls back to the whole-tenant message."""
    ids = sorted({str(a) for a in asset_ids or []})
    if not ids:
        return
    if len(ids) > MAX_SCOPED_ASSETS:
        enqueue(conn, tenant_id, topic, dedup_key=topic)
        return
    enqueue(conn, tenant_id, topic, {"asset_ids": ids}, dedup_key=f"{topic}:{sha256_json(ids)[:24]}")


def enqueue_projection(conn: Connection, tenant_id: str, asset_ids: Any = None) -> None:
    """Queue a graph projection. Pass ``asset_ids`` only when everything that changed belongs to the
    records named: an asset (the asset itself, its components, findings, alerts and their events) or,
    by its own id, an incident, plan, control, obligation or piece of evidence (its node and the
    relationships its rows state). The projection then reads just that. Name the assets at the other
    end of a new relationship too, so the result does not depend on the order messages are handled in.
    Services, identities and bulk imports need the whole-tenant run, which is what you get without
    ``asset_ids``."""
    if asset_ids is None:
        enqueue(conn, tenant_id, "graph.project", dedup_key="graph.project")
    else:
        enqueue_for_assets(conn, tenant_id, "graph.project", asset_ids)
