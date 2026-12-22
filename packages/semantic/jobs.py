"""Background validation of a tenant's RDF view, for tenants over the request limit.

A job is one row in ``semantic_validations``. Since owner decision D-9 it runs in bounded steps: the first step
builds the tenant's graph on the tenant connection and keeps it, as compressed N-Triples, in
``semantic_validation_graphs``; every step then checks a part of that same graph against the shipped shapes, so the
verdict is about one moment: the records as they were when the graph was built. The kept graph is the job's working
copy and nothing else: it is deleted in the transaction that stores the verdict or the failure, and nothing but
this module reads it. A job that is waiting, running, failed or too large has no verdict, and no verdict is never a pass.
"""
import hashlib
import time
import zlib
from typing import Any

from rdflib import BNode, Graph, URIRef
from sqlalchemy.engine import Connection

from packages.core.db import execute, execute_many, jdump, one, rows
from packages.core.outbox import enqueue
from packages.semantic import export as sem

TOPIC = "semantic.validate"
MAX_JOB_TRIPLES = 1_000_000            # about twice the largest graph ever validated here (docs/performance.md)
MAX_STORED_RESULTS = 200
NODE_BATCH = 500                       # nodes checked per call of the checker
STEP_SECONDS = 60.0                    # a step starts no further batch after this long; one batch can exceed it
PART_LINES = 20_000                    # N-Triples lines per stored part
COLUMNS = ("id, status, requested_by, mapping_version, triples, content_sha256, conforms, result_count, failure, "
           "created_at, finished_at, built_at, nodes_total, nodes_done, steps")
NOTE = ("A verdict describes the records as they were when the job built its graph (built_at); they may have changed "
        "since. A job that is queued, running, failed or too large has no verdict, which is not a pass.")


def request(conn: Connection, tenant_id: str, user_id: str) -> tuple[dict[str, Any], bool]:
    """Queue a validation, or return the one already waiting or running. The message is queued again either way,
    so a job whose message was lost is picked up by asking again."""
    row = one(conn, f"SELECT {COLUMNS} FROM semantic_validations WHERE status IN ('queued', 'running')")  # noqa: S608
    created = row is None
    if created:
        row = one(conn, f"""INSERT INTO semantic_validations (tenant_id, requested_by) VALUES (:t, :u)
                            ON CONFLICT DO NOTHING RETURNING {COLUMNS}""", t=tenant_id, u=user_id)  # noqa: S608
        if row is None:   # someone asked in the same moment: theirs is the tenant's job
            created = False
            row = one(conn, f"SELECT {COLUMNS} FROM semantic_validations WHERE status IN ('queued', 'running')")  # noqa: S608
    assert row is not None
    _next(conn, tenant_id, row)
    return row, created


def _next(conn: Connection, tenant_id: str, job: dict[str, Any]) -> None:
    enqueue(conn, tenant_id, TOPIC, {"validation_id": str(job["id"])}, dedup_key=f"{TOPIC}:{job['id']}:{job.get('steps') or 0}")


def _nodes(g: Graph) -> list[URIRef]:
    return sorted({n for n in g.all_nodes() if isinstance(n, URIRef)}, key=str)


def _keep(conn: Connection, tenant_id: str, job_id: Any, text: str) -> None:
    lines = text.splitlines(keepends=True)
    execute_many(conn, "INSERT INTO semantic_validation_graphs (validation_id, part, tenant_id, content) VALUES (:v, :p, :t, :c)",
                 [{"v": job_id, "p": i // PART_LINES, "t": tenant_id, "c": zlib.compress("".join(lines[i:i + PART_LINES]).encode())}
                  for i in range(0, len(lines), PART_LINES)])


def _kept(conn: Connection, job_id: Any) -> str:
    return "".join(zlib.decompress(bytes(r["content"])).decode()
                   for r in rows(conn, "SELECT content FROM semantic_validation_graphs WHERE validation_id = :v ORDER BY part", v=job_id))


class KeptGraphChanged(Exception):
    """The kept graph no longer has the content hash recorded when it was built."""


def run(conn: Connection, tenant_id: str, payload: dict[str, Any]) -> None:
    """Worker handler: one bounded step. Does nothing if the job is gone, finished, or held by another worker."""
    job = one(conn, """SELECT id, status, content_sha256, nodes_total, nodes_done, steps, report FROM semantic_validations
                       WHERE id = CAST(:i AS uuid) AND status IN ('queued', 'running') FOR UPDATE SKIP LOCKED""", i=payload["validation_id"])
    if job is None:
        return
    started = time.monotonic()
    try:
        if job["status"] == "queued":
            tenant = one(conn, "SELECT id, slug, name FROM tenants")
            assert tenant is not None
            g, stats = sem.build_graph(conn, tenant, max_per_kind=None)
            common = {"mapping_version": stats["mapping_version"], "triples": stats["triples"], "content_sha256": stats["content_sha256"]}
            counts = {"entities": stats["entities"], "relationships": stats["relationships"]}
            if len(g) > MAX_JOB_TRIPLES:
                _finish(conn, job["id"], "failed", failure="too_large", **common, report={"limit": MAX_JOB_TRIPLES, **counts})
                return
            if any(isinstance(n, BNode) for n in g.all_nodes()):
                # A blank node has no name that survives being stored and read again: such a graph is checked whole, now.
                conforms, results = sem.check_nodes(g)
                _finish(conn, job["id"], "completed", conforms=conforms, result_count=len(results), **common,
                        report={"by_shape": sem.count_by_shape(results), "results": sem.public(results[:MAX_STORED_RESULTS]),
                                "shapes": sem.shape_count(), **counts})
                return
            nodes = _nodes(g)
            _keep(conn, tenant_id, job["id"], sem.ntriples(g))
            execute(conn, """UPDATE semantic_validations SET status = 'running', built_at = clock_timestamp(), nodes_total = :n,
                               mapping_version = :mv, triples = :tr, content_sha256 = :h, updated_at = clock_timestamp(),
                               version = version + 1 WHERE id = :i""",
                    n=len(nodes), mv=common["mapping_version"], tr=common["triples"], h=common["content_sha256"], i=job["id"])
            state: dict[str, Any] = {"results": [], "by_shape": {}, "result_count": 0, "conforms": True, **counts}
            done = 0
        else:
            text = _kept(conn, job["id"])
            if hashlib.sha256(text.encode()).hexdigest() != job["content_sha256"]:
                raise KeptGraphChanged
            g = Graph()
            g.parse(data=text, format="nt")
            nodes, state, done = _nodes(g), dict(job["report"]["partial"]), job["nodes_done"]
            if len(nodes) != job["nodes_total"]:
                raise KeptGraphChanged
        # The node list is taken from the records' own graph; the ontology is added once for the step, not once per batch.
        sem.with_ontology(g)
        while done < len(nodes):
            conforms, results = sem.check_nodes(g, nodes[done:done + NODE_BATCH], has_ontology=True)
            state["conforms"] = state["conforms"] and conforms
            state["result_count"] += len(results)
            state["by_shape"] = sem.count_by_shape(results, state["by_shape"])
            state["results"] = sem.merge_results(state["results"], results, MAX_STORED_RESULTS)
            done = min(done + NODE_BATCH, len(nodes))
            if time.monotonic() - started >= STEP_SECONDS:
                break
    except Exception as e:  # noqa: BLE001  the job records that it failed; the class name only, never the message
        _finish(conn, job["id"], "failed", failure=type(e).__name__)
        return
    if done < len(nodes):
        steps = job["steps"] + 1
        execute(conn, """UPDATE semantic_validations SET nodes_done = :d, steps = :s, report = CAST(:r AS jsonb),
                           updated_at = clock_timestamp(), version = version + 1 WHERE id = :i""",
                d=done, s=steps, r=jdump({"partial": state}), i=job["id"])
        _next(conn, tenant_id, {"id": job["id"], "steps": steps})
        return
    _finish(conn, job["id"], "completed", conforms=state["conforms"], result_count=state["result_count"], nodes_done=done,
            steps=job["steps"] + 1,
            report={"by_shape": state["by_shape"], "results": sem.public(state["results"]), "shapes": sem.shape_count(),
                    "entities": state["entities"], "relationships": state["relationships"]})


def _finish(conn: Connection, job_id: Any, status: str, *, failure: str | None = None, conforms: bool | None = None,
            result_count: int | None = None, mapping_version: str | None = None, triples: int | None = None,
            content_sha256: str | None = None, report: dict[str, Any] | None = None, nodes_done: int | None = None,
            steps: int | None = None) -> None:
    """Store the verdict or the failure and delete the job's kept graph, together."""
    execute(conn, "DELETE FROM semantic_validation_graphs WHERE validation_id = :i", i=job_id)
    execute(conn, """UPDATE semantic_validations SET status = :st, failure = :f, conforms = :c, result_count = :n,
                       mapping_version = coalesce(:mv, mapping_version), triples = coalesce(:tr, triples),
                       content_sha256 = coalesce(:h, content_sha256), report = CAST(:r AS jsonb),
                       nodes_done = coalesce(:nd, nodes_done), steps = coalesce(:sp, steps),
                       finished_at = clock_timestamp(), updated_at = clock_timestamp(), version = version + 1 WHERE id = :i""",
            st=status, f=failure, c=conforms, n=result_count, mv=mapping_version, tr=triples, h=content_sha256,
            r=jdump(report or {}), nd=nodes_done, sp=steps, i=job_id)


def recent(conn: Connection, limit: int = 20) -> list[dict[str, Any]]:
    return rows(conn, f"SELECT {COLUMNS} FROM semantic_validations ORDER BY created_at DESC, id DESC LIMIT :n",  # noqa: S608
                n=max(1, min(limit, 100)))


def get(conn: Connection, job_id: str) -> dict[str, Any] | None:
    found = one(conn, f"SELECT {COLUMNS}, report FROM semantic_validations WHERE id = CAST(:i AS uuid)", i=job_id)  # noqa: S608
    if found and found["status"] == "running":
        found["report"] = {}        # partial results are the job's working state, not a verdict
    return found
