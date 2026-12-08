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
