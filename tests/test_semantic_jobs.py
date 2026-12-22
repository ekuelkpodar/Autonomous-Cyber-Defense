"""Background validation (M1.4): a durable job with a stored verdict and content hash; no verdict is never a pass."""
import pytest
from sqlalchemy.exc import IntegrityError

from packages.core.db import execute, scalar, tenant_conn
from packages.semantic import export as sem
from packages.semantic import jobs


def job(t, job_id: str) -> dict:
    r = t.get(f"/semantic/validations/{job_id}", role="viewer")
    assert r.status_code == 200, r.text
    return r.json()


@pytest.mark.security
def test_job_is_queued_once_survives_until_a_worker_runs_and_stores_its_verdict(tenant_a, tenant_b):
    tenant_a.seed()
    assert tenant_a.post("/semantic/validations", role="viewer").status_code == 403
    assert tenant_a.client.post("/api/v1/semantic/validations").status_code == 401
    first = tenant_a.post("/semantic/validations")
    assert first.status_code == 202, first.text
    queued = first.json()
    assert queued["status"] == "queued" and queued["created"] is True and queued["conforms"] is None and "not a pass" in queued["note"]
    again = tenant_a.post("/semantic/validations", role="auditor").json()
    assert again["id"] == queued["id"] and again["created"] is False                 # one waits at a time
    # Nothing has run: the job is a row in the database, with no verdict.
    waiting = job(tenant_a, queued["id"])
    assert waiting["status"] == "queued" and waiting["conforms"] is None and waiting["content_sha256"] is None
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM audit_log WHERE action = 'semantic.validation.request'") == 1
        with pytest.raises(IntegrityError):                                         # a waiting job cannot be given a verdict
            execute(c, "UPDATE semantic_validations SET conforms = true WHERE id = :i", i=queued["id"])

    tenant_a.drain()
    done = job(tenant_a, queued["id"])
    summary = tenant_a.get("/semantic/summary").json()
    assert done["status"] == "completed" and done["conforms"] is True and done["result_count"] == 0 and done["finished_at"]
    assert done["finished_at"] > done["created_at"]            # the time the work ended, not the time the worker's transaction began
    assert done["content_sha256"] == summary["content_sha256"] and done["triples"] == summary["triples"]
    assert done["mapping_version"] == summary["mapping_version"] and done["report"]["by_shape"] == {} and done["report"]["shapes"] >= 20
    listed = tenant_a.get("/semantic/validations", role="viewer").json()
    assert [i["id"] for i in listed["items"]] == [queued["id"]] and "report" not in listed["items"][0]
    nxt = tenant_a.post("/semantic/validations").json()                              # a finished job does not block the next
    assert nxt["id"] != queued["id"] and nxt["created"] is True
    tenant_a.drain()

    # Another tenant sees none of it.
    assert tenant_b.get("/semantic/validations").json()["items"] == []
    assert tenant_b.get(f"/semantic/validations/{queued['id']}").status_code == 404
    assert tenant_a.get("/semantic/validations/not-a-uuid").status_code == 404


def test_job_reports_violations_and_a_lost_message_is_recovered_by_asking_again(tenant_a):
    tenant_a.seed()
    with tenant_conn(tenant_a.admin, tenant_a.id) as c:
        execute(c, "UPDATE software_components SET purl = 'not-a-package-url' WHERE tenant_id = :t", t=tenant_a.id)
    queued = tenant_a.post("/semantic/validations").json()
    with tenant_conn(tenant_a.admin, tenant_a.id) as c:                              # the message is lost before any worker sees it
        execute(c, "DELETE FROM outbox WHERE tenant_id = :t AND topic = :topic", t=tenant_a.id, topic=jobs.TOPIC)
    tenant_a.drain()
    assert job(tenant_a, queued["id"])["status"] == "queued"
    assert tenant_a.post("/semantic/validations").json()["id"] == queued["id"]
    tenant_a.drain()
    done = job(tenant_a, queued["id"])
    assert done["status"] == "completed" and done["conforms"] is False and done["result_count"] >= 1
    assert done["report"]["by_shape"] == {"shp:SoftwareComponentShape": done["result_count"]}
    assert done["report"]["results"][0]["path"] == "asset:purl"
    with tenant_a.conn() as c:                                                       # reported, not repaired
        assert scalar(c, "SELECT count(*) FROM software_components WHERE purl = 'not-a-package-url'") >= 1
    # A second delivery of the same message changes nothing.
    with tenant_a.conn() as c:
        jobs.run(c, tenant_a.id, {"validation_id": queued["id"]})
    assert job(tenant_a, queued["id"])["finished_at"] == done["finished_at"]


def test_too_large_and_failed_jobs_have_no_verdict_and_leak_no_error_text(tenant_a, monkeypatch):
    tenant_a.seed()
    monkeypatch.setattr(jobs, "MAX_JOB_TRIPLES", 10)
    big = tenant_a.post("/semantic/validations").json()
    tenant_a.drain()
    out = job(tenant_a, big["id"])
    assert out["status"] == "failed" and out["failure"] == "too_large" and out["conforms"] is None
    assert out["triples"] > 10 and out["report"]["limit"] == 10 and out["content_sha256"]

    def boom(*a, **k):
        raise RuntimeError("database password is hunter2")
    monkeypatch.setattr(sem, "build_graph", boom)
    broken = tenant_a.post("/semantic/validations")
    tenant_a.drain()
    r = tenant_a.get(f"/semantic/validations/{broken.json()['id']}")
    assert r.json()["status"] == "failed" and r.json()["failure"] == "RuntimeError" and r.json()["conforms"] is None
    assert "hunter2" not in r.text and "hunter2" not in tenant_a.get("/semantic/validations").text


def test_a_job_runs_in_bounded_steps_over_one_kept_graph_and_gives_the_verdict_of_checking_it_whole(tenant_a, tenant_b, monkeypatch):
    """Owner decision D-9: the graph is built once and kept for the job; every step checks the same records."""
    tenant_a.seed()
    tenant_b.seed()
    with tenant_conn(tenant_a.admin, tenant_a.id) as c:
        execute(c, "UPDATE software_components SET purl = 'not-a-package-url' WHERE tenant_id = :t", t=tenant_a.id)
    with tenant_a.conn() as c:
        tenant = dict(c.exec_driver_sql("SELECT id, slug, name FROM tenants").mappings().one())
        g, stats = sem.build_graph(c, tenant, max_per_kind=None)
    whole = sem.validate_graph(g, max_triples=None)
    assert whole["conforms"] is False and whole["result_count"] >= 1
    monkeypatch.setattr(jobs, "NODE_BATCH", 7)
    monkeypatch.setattr(jobs, "STEP_SECONDS", 0.0)                                    # one batch of nodes per step
    monkeypatch.setattr(jobs, "PART_LINES", 50)
    queued = tenant_a.post("/semantic/validations").json()
    with tenant_a.conn() as c:
        jobs.run(c, tenant_a.id, {"validation_id": queued["id"]})
    running = job(tenant_a, queued["id"])
    # Built and kept, one step done, no verdict, and the working state is not shown as one.
    assert running["status"] == "running" and running["built_at"] and running["conforms"] is None and running["report"] == {}
    assert running["content_sha256"] == stats["content_sha256"] and 0 < running["nodes_done"] == 7 < running["nodes_total"]
    assert tenant_a.post("/semantic/validations").json()["id"] == queued["id"]       # still one job at a time
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM semantic_validation_graphs") > 1
        with pytest.raises(IntegrityError), c.begin_nested():                         # a running job cannot be given a verdict
            execute(c, "UPDATE semantic_validations SET conforms = true WHERE id = :i", i=queued["id"])
    with tenant_b.conn() as c:
        assert scalar(c, "SELECT count(*) FROM semantic_validation_graphs") == 0     # another tenant sees no part of it
    # The records change while the job runs: the verdict stays about the graph that was built.
    with tenant_conn(tenant_a.admin, tenant_a.id) as c:
        execute(c, "UPDATE software_components SET purl = NULL WHERE tenant_id = :t", t=tenant_a.id)
    tenant_a.drain()
    done = job(tenant_a, queued["id"])
    assert done["status"] == "completed" and done["steps"] > 3 and done["nodes_done"] == done["nodes_total"]
    assert done["content_sha256"] == stats["content_sha256"] and done["triples"] == stats["triples"]
    assert tenant_a.get("/semantic/summary").json()["content_sha256"] != done["content_sha256"]
    assert (done["conforms"], done["result_count"], done["report"]["by_shape"], done["report"]["results"]) == (
        whole["conforms"], whole["result_count"], whole["by_shape"], whole["results"])
    assert done["built_at"] < done["finished_at"] and "when the job built its graph" in done["note"]
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM semantic_validation_graphs") == 0     # the kept graph went with the verdict

    # A kept graph that no longer matches its recorded hash ends the job without a verdict.
    second = tenant_a.post("/semantic/validations").json()
    with tenant_a.conn() as c:
        jobs.run(c, tenant_a.id, {"validation_id": second["id"]})
    with tenant_conn(tenant_a.admin, tenant_a.id) as c:
        execute(c, "DELETE FROM semantic_validation_graphs WHERE validation_id = :v AND part = 0", v=second["id"])
    tenant_a.drain()
    failed = job(tenant_a, second["id"])
    assert failed["status"] == "failed" and failed["failure"] == "KeptGraphChanged" and failed["conforms"] is None
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM semantic_validation_graphs") == 0


def test_the_node_list_is_looked_up_as_a_set_and_answers_as_the_list_would():
    """The checker asks `target in focus_nodes` for every target; a plain list made that the largest cost of a step."""
    from pyshacl import validator
    from rdflib import Literal, URIRef
    assert sem.FAST_FOCUS_LOOKUP is True and validator.Validator.make_executor._acip_focus is True
    items = [URIRef("urn:x:1"), URIRef("urn:x:2")]
    fast = sem._FocusNodes(items)
    assert list(fast) == items and len(fast) == 2
    for probe in (URIRef("urn:x:1"), URIRef("urn:x:3"), Literal("urn:x:1"), "urn:x:2"):
        assert (probe in fast) == (probe in items), probe
    # The executor the checker builds holds the fast list, so a batch is filtered through it.
    seen = []
    original = validator.Validator.make_executor

    def spy(self):
        ex = original(self)
        seen.append(type(ex.focus_nodes))
        return ex
    validator.Validator.make_executor = spy
    try:
        g = sem.with_ontology(sem.Graph())
        assert sem.check_nodes(g, [URIRef("urn:x:1")], has_ontology=True) == (True, [])
    finally:
        validator.Validator.make_executor = original
    assert seen == [sem._FocusNodes]


def test_a_name_with_a_line_separator_survives_the_text_form_a_job_keeps_between_steps():
    """U+2028 and a form feed are not line ends in N-Triples; cutting a statement there made every later step fail."""
    from rdflib import Graph, Literal, URIRef

    from packages.semantic import export as sem
    g = Graph()
    for i, odd in enumerate(("line\u2028separator", "paragraph\u2029separator", "form\x0cfeed", "next\u0085line", "new\nline", "plain")):
        g.add((URIRef(f"https://example.invalid/a{i}"), URIRef("https://example.invalid/name"), Literal(odd)))
    text = sem.ntriples(g)
    back = Graph()
    back.parse(data=text, format="nt")
    assert set(back) == set(g) and len(text.rstrip("\n").split("\n")) == len(g) and sem.ntriples(back) == text
