"""Background validation of a tenant's RDF view, for tenants over the request limit.

A job is one row in ``semantic_validations``. The worker builds the tenant's graph on the tenant
connection, checks it against the shipped shapes and stores the verdict with the content hash of what
it checked. A job that is waiting, failed or too large has no verdict, and no verdict is never a pass.
The stored verdict describes the records as they were when the job finished.
"""
from typing import Any

from sqlalchemy.engine import Connection

from packages.core.db import execute, jdump, one, rows
from packages.core.outbox import enqueue
from packages.semantic import export as sem

TOPIC = "semantic.validate"
MAX_JOB_TRIPLES = 1_000_000            # about twice the largest graph ever validated here (docs/performance.md)
MAX_STORED_RESULTS = 200
COLUMNS = ("id, status, requested_by, mapping_version, triples, content_sha256, conforms, result_count, failure, "
           "created_at, finished_at")
NOTE = ("A verdict describes the records as they were when the job finished; they may have changed since. "
        "A job that is queued, failed or too large has no verdict, which is not a pass.")


def request(conn: Connection, tenant_id: str, user_id: str) -> tuple[dict[str, Any], bool]:
    """Queue a validation, or return the one already waiting. The message is queued again either way,
    so a job whose message was lost is picked up by asking again."""
    row = one(conn, f"SELECT {COLUMNS} FROM semantic_validations WHERE status = 'queued'")  # noqa: S608
    created = row is None
    if created:
        row = one(conn, f"""INSERT INTO semantic_validations (tenant_id, requested_by) VALUES (:t, :u)
                            RETURNING {COLUMNS}""", t=tenant_id, u=user_id)  # noqa: S608
    assert row is not None
    enqueue(conn, tenant_id, TOPIC, {"validation_id": str(row["id"])}, dedup_key=f"{TOPIC}:{row['id']}")
    return row, created


def run(conn: Connection, tenant_id: str, payload: dict[str, Any]) -> None:
    """Worker handler. Does nothing if the job is gone, finished, or held by another worker."""
    job = one(conn, "SELECT id FROM semantic_validations WHERE id = CAST(:i AS uuid) AND status = 'queued' FOR UPDATE SKIP LOCKED",
              i=payload["validation_id"])
    if job is None:
        return
    tenant = one(conn, "SELECT id, slug, name FROM tenants")
    assert tenant is not None
    try:
        g, stats = sem.build_graph(conn, tenant, max_per_kind=None)
        report = sem.validate_graph(g, max_triples=MAX_JOB_TRIPLES)
    except Exception as e:  # noqa: BLE001  the job records that it failed; the class name only, never the message
        _finish(conn, job["id"], "failed", failure=type(e).__name__)
        return
    common = {"mapping_version": stats["mapping_version"], "triples": stats["triples"], "content_sha256": stats["content_sha256"]}
    if not report["validated"]:
        _finish(conn, job["id"], "failed", failure="too_large", **common,
                report={"limit": report.get("limit"), "entities": stats["entities"], "relationships": stats["relationships"]})
        return
    _finish(conn, job["id"], "completed", conforms=report["conforms"], result_count=report["result_count"], **common,
            report={"by_shape": report["by_shape"], "results": report["results"][:MAX_STORED_RESULTS], "shapes": report["shapes"],
                    "entities": stats["entities"], "relationships": stats["relationships"]})


def _finish(conn: Connection, job_id: Any, status: str, *, failure: str | None = None, conforms: bool | None = None,
            result_count: int | None = None, mapping_version: str | None = None, triples: int | None = None,
            content_sha256: str | None = None, report: dict[str, Any] | None = None) -> None:
    execute(conn, """UPDATE semantic_validations SET status = :st, failure = :f, conforms = :c, result_count = :n,
                       mapping_version = :mv, triples = :tr, content_sha256 = :h, report = CAST(:r AS jsonb),
                       finished_at = clock_timestamp(), updated_at = clock_timestamp(), version = version + 1 WHERE id = :i""",
            st=status, f=failure, c=conforms, n=result_count, mv=mapping_version, tr=triples, h=content_sha256,
            r=jdump(report or {}), i=job_id)


def recent(conn: Connection, limit: int = 20) -> list[dict[str, Any]]:
    return rows(conn, f"SELECT {COLUMNS} FROM semantic_validations ORDER BY created_at DESC, id DESC LIMIT :n",  # noqa: S608
                n=max(1, min(limit, 100)))


def get(conn: Connection, job_id: str) -> dict[str, Any] | None:
    return one(conn, f"SELECT {COLUMNS}, report FROM semantic_validations WHERE id = CAST(:i AS uuid)", i=job_id)  # noqa: S608
