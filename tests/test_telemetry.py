"""OpenTelemetry: what is recorded, what is never recorded, and that it is off by default."""
import gzip
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from packages.core import telemetry
from packages.core.db import execute, rows
from packages.core.outbox import enqueue
from workers.outbox import run_once


@pytest.fixture
def otel(engines):
    spans, reader = InMemorySpanExporter(), InMemoryMetricReader()
    telemetry.configure("acip-test", spans, reader, batch=False)
    _admin, app = engines
    telemetry.use_database(app)
    yield spans, reader
    telemetry.set_backlog_source(None)
    telemetry.set_feed_source(None)
    telemetry.shutdown()


def points(reader) -> dict[str, list[tuple[dict, object]]]:
    """metric name -> [(attributes, data point)] of everything recorded so far."""
    out: dict[str, list[tuple[dict, object]]] = {}
    data = reader.get_metrics_data()
    for rm in (data.resource_metrics if data else []):
        for sm in rm.scope_metrics:
            for m in sm.metrics:
                out.setdefault(m.name, []).extend((dict(p.attributes), p) for p in m.data.data_points)
    return out


def total(pts, name, **match) -> float:
    return sum(p.value for a, p in pts.get(name, []) if all(a.get(k) == v for k, v in match.items()))


def test_off_by_default_and_calls_are_noops():
    from apps.api.settings import Settings
    assert Settings().otel_endpoint == "" and telemetry.configure_from_settings(Settings(), "x") is False
    assert not telemetry.enabled()
    telemetry.count("acip.http.server.requests", **{"http.route": "/x"})
    telemetry.record("acip.outbox.lag", 1.0, topic="t")
    with telemetry.span("nothing", topic="t") as s:
        s.set(topic="t")
        assert s.trace_id is None
    assert telemetry.current_trace_id() is None


def test_requests_policy_imports_and_worker_are_measured(tenant_a, otel):
    spans, reader = otel
    tenant_a.seed()
    alert = tenant_a.get("/alerts").json()["items"][0]
    secret_query = "needle-in-query-string"
    assert tenant_a.get(f"/alerts/{alert['id']}", params={"q": secret_query}).status_code == 200
    assert tenant_a.post("/imports/assets", {"assets": []}, role="viewer").status_code == 403
    assert tenant_a.get("/no-such-route").status_code == 404
    parent = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"
    r = tenant_a.client.get("/api/v1/assets", headers={**tenant_a.h(), "traceparent": parent})
    assert r.status_code == 200
    pts = points(reader)

    # Requests: by route template and status class.
    assert total(pts, "acip.http.server.requests", **{"http.route": "/api/v1/alerts/{alert_id}", "status_class": "2xx"}) == 1
    assert total(pts, "acip.http.server.requests", **{"http.route": "/api/v1/imports/assets", "status_class": "4xx"}) == 1
    assert total(pts, "acip.http.server.requests", **{"http.route": "unmatched", "status_class": "4xx"}) == 1
    dur = [p for a, p in pts["acip.http.server.duration"] if a["http.route"] == "/api/v1/alerts/{alert_id}"]
    assert dur and dur[0].count == 1 and dur[0].sum > 0
    # Policy decisions: the viewer's denial is counted with its rule.
    assert total(pts, "acip.policy.decisions", kind="permission", outcome="deny", rule="default_deny") == 1
    assert total(pts, "acip.policy.decisions", kind="permission", outcome="allow") >= 4
    # Imports: the seed's records, by kind and outcome.
    assert total(pts, "acip.import.records", kind="events", outcome="accepted") > 0
    assert total(pts, "acip.import.records", kind="inventory", outcome="accepted") > 0
    assert total(pts, "acip.feed.syncs", source="synthetic-advisories") == 1
    # Worker: every handled message is counted, with its lag and handling time by topic.
    assert total(pts, "acip.outbox.messages", topic="graph.project", outcome="done") >= 1
    lag = {a["topic"]: p for a, p in pts["acip.outbox.lag"]}
    assert lag["graph.project"].count >= 1 and lag["graph.project"].sum >= 0 and "detect.events" in lag
    assert {a["topic"] for a, _ in pts["acip.outbox.handler.duration"]} >= {"graph.project", "detect.events"}

    # Spans: named by template; the incoming trace context is continued.
    done = spans.get_finished_spans()
    names = {s.name for s in done}
    assert {"GET /api/v1/alerts/{alert_id}", "POST /api/v1/imports/assets", "GET unmatched", "outbox graph.project"} <= names
    assets = next(s for s in done if s.name == "GET /api/v1/assets" and s.parent is not None)
    assert format(assets.context.trace_id, "032x") == "0af7651916cd43dd8448eb211c80319c"
    worker = next(s for s in done if s.name == "outbox graph.project" and s.attributes["acip.tenant_id"] == tenant_a.id)
    assert worker.attributes["acip.tenant_id"] == tenant_a.id and worker.attributes["acip.outbox.attempt"] == 1

    # Nothing outside the allow-list, in any span or metric: no path, query, e-mail, slug, token or name.
    for s in done:
        assert set(s.attributes) <= telemetry.ALLOWED_ATTRIBUTES, s.attributes
    for name, series in pts.items():
        for attrs, _ in series:
            assert set(attrs) <= telemetry.ALLOWED_ATTRIBUTES - {"acip.tenant_id", "acip.request_id", "acip.outbox.message_id"}, (name, attrs)
    blob = json.dumps([[s.name, dict(s.attributes), s.status.description] for s in done], default=str) + \
        json.dumps([[n, a] for n, series in pts.items() for a, _ in series], default=str)
    token = tenant_a.h()["Authorization"].split()[1]
    for forbidden in (secret_query, alert["id"], tenant_a.slug, "analyst@", token, "Demo web server"):
        assert forbidden not in blob, forbidden
    assert tenant_a.id not in json.dumps([[n, a] for n, series in pts.items() for a, _ in series], default=str)


def test_failures_and_backlog_are_visible_without_error_text(tenant_a, otel, engines):
    spans, reader = otel
    _admin, app = engines

    def boom(conn, tenant_id, payload):
        raise RuntimeError("secret detail that must not be exported")
    with tenant_a.conn() as c:
        enqueue(c, tenant_a.id, "test.fail", {"x": 1})
        enqueue(c, tenant_a.id, "test.unknown-topic-from-a-bad-message", {})
        execute(c, "UPDATE outbox SET created_at = now() - interval '90 seconds' WHERE topic = 'test.fail'")
    before = points(reader)
    assert total(before, "acip.outbox.backlog", topic="test.fail", status="pending") == 1
    assert [p.value for a, p in before["acip.outbox.oldest.age"] if a["topic"] == "test.fail"][0] >= 90
    assert run_once(app, handlers={"test.fail": boom}) == 0
    pts = points(reader)
    assert total(pts, "acip.outbox.messages", topic="test.fail", outcome="retry") == 1
    # A topic without a handler is reported as "unknown", so message content cannot create series.
    assert total(pts, "acip.outbox.messages", topic="unknown", outcome="retry") == 1
    assert not any("unknown-topic" in str(a) for a, _ in pts["acip.outbox.messages"] + pts["acip.outbox.handler.duration"])
    failed = next(s for s in spans.get_finished_spans() if s.name == "outbox test.fail")
    assert failed.status.status_code.name == "ERROR" and failed.status.description == "RuntimeError"
    assert not failed.events and "secret detail" not in json.dumps([dict(failed.attributes), failed.status.description])
    # The statistics function exposes aggregates only.
    with app.connect() as c:
        stats = rows(c, "SELECT * FROM outbox_stats()")
    assert stats and set(stats[0]) == {"topic", "status", "messages", "oldest_age_seconds"}
    with tenant_a.conn() as c:
        execute(c, "DELETE FROM outbox WHERE topic LIKE 'test.%'")


def test_attributes_outside_the_allow_list_are_dropped(otel):
    spans, reader = otel
    telemetry.count("acip.http.server.requests", email="someone@example.com", **{"http.route": "/x"})
    telemetry.count("not.a.registered.metric", topic="t")
    with telemetry.span("s", user="someone", topic="t") as s:
        s.set(payload="raw", outcome="ok")
    pts = points(reader)
    assert [a for a, _ in pts["acip.http.server.requests"]] == [{"http.route": "/x"}] and "not.a.registered.metric" not in pts
    assert dict(spans.get_finished_spans()[0].attributes) == {"topic": "t", "outcome": "ok"}


def test_otlp_http_export_reaches_a_local_receiver(tenant_a):
    """The real OTLP/HTTP exporters against a receiver on localhost. This shows that the export
    path produces valid OTLP requests; it is not a test against any real collector or backend."""
    from opentelemetry.proto.collector.metrics.v1.metrics_service_pb2 import ExportMetricsServiceRequest
    from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest

    from apps.api.settings import Settings
    got: dict[str, list[bytes]] = {"/v1/traces": [], "/v1/metrics": []}

    class Receiver(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802 - http.server API
            body = self.rfile.read(int(self.headers["content-length"]))
            if self.headers.get("content-encoding") == "gzip":
                body = gzip.decompress(body)
            got.setdefault(self.path, []).append(body)
            self.send_response(200)
            self.send_header("content-type", "application/x-protobuf")
            self.end_headers()

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Receiver)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        settings = Settings(otel_endpoint=f"http://127.0.0.1:{server.server_port}/", otel_metric_interval_seconds=3600)
        assert telemetry.configure_from_settings(settings, "acip-otlp-test") is True
        assert tenant_a.get("/assets").status_code == 200
        telemetry.flush()
    finally:
        telemetry.shutdown()
        server.shutdown()
    traces = ExportTraceServiceRequest.FromString(got["/v1/traces"][0])
    resource = {a.key: a.value.string_value for a in traces.resource_spans[0].resource.attributes}
    assert resource["service.name"] == "acip-otlp-test"
    names = [s.name for body in got["/v1/traces"] for rs in ExportTraceServiceRequest.FromString(body).resource_spans
             for ss in rs.scope_spans for s in ss.spans]
    assert "GET /api/v1/assets" in names
    metric_names = {m.name for body in got["/v1/metrics"] for rm in ExportMetricsServiceRequest.FromString(body).resource_metrics
                    for sm in rm.scope_metrics for m in sm.metrics}
    assert {"acip.http.server.requests", "acip.http.server.duration", "acip.policy.decisions"} <= metric_names


def test_worker_spans_join_the_trace_of_the_request_that_queued_the_work(tenant_a, otel):
    """One trace from the import request through detection to the projection it caused."""
    spans, _reader = otel
    tenant_a.seed(events=False)
    spans.clear()
    import json as _json
    from pathlib import Path
    events = _json.loads(Path("fixtures/synthetic/demo_a_events.json").read_text())["events"]
    for e in events:
        e["tenant_id"] = tenant_a.slug
    assert tenant_a.post("/imports/events", {"events": events}).status_code == 201
    with tenant_a.conn() as c:
        queued = rows(c, "SELECT topic, trace_context FROM outbox WHERE status = 'pending'")
    assert queued and all(q["trace_context"] and len(q["trace_context"]) == 55 for q in queued)
    tenant_a.drain()
    done = spans.get_finished_spans()
    request = next(s for s in done if s.name == "POST /api/v1/imports/events")
    detect = next(s for s in done if s.name == "outbox detect.events")
    project = next(s for s in done if s.name == "outbox graph.project")
    # Detection was queued by the request; the projection was queued by detection.
    assert detect.context.trace_id == request.context.trace_id and detect.parent.span_id == request.context.span_id
    assert project.context.trace_id == request.context.trace_id and project.parent.span_id == detect.context.span_id
    # With telemetry off nothing is stored.
    telemetry.shutdown()
    with tenant_a.conn() as c:
        enqueue(c, tenant_a.id, "test.untraced", {})
        assert rows(c, "SELECT trace_context FROM outbox WHERE topic = 'test.untraced'") == [{"trace_context": None}]
        execute(c, "DELETE FROM outbox WHERE topic = 'test.untraced'")


def test_plan_agent_export_and_feed_age_are_measured(tenant_a, otel):
    _spans, reader = otel
    tenant_a.seed()
    alerts = tenant_a.get("/alerts").json()["items"]
    inc = tenant_a.post("/incidents", {"title": "Telemetry", "severity": "low", "alert_ids": [alerts[0]["id"]]}).json()
    assert tenant_a.post("/agent-runs", {"incident_id": inc["id"], "task_type": "incident_summary"}).status_code == 201
    assert tenant_a.post("/exports", {"incident_id": inc["id"]}).status_code == 201
    plan = tenant_a.post("/plans", {"incident_id": inc["id"], "action_type": "isolate_endpoint",
                                    "target_asset_ids": [alerts[0]["asset_id"]], "rationale": "telemetry test",
                                    "expected_outcome": "endpoint isolated", "rollback_description": "rejoin",
                                    "idempotency_key": "telemetry-0001"}).json()
    assert plan["state"] == "DENIED"
    pts = points(reader)
    assert total(pts, "acip.agent.runs", provider="mock") == 1 and total(pts, "acip.agent.tokens", provider="mock") > 0
    assert total(pts, "acip.exports", outcome="created") == 1
    # The external action is refused by policy, and that shows up as a denied transition.
    assert total(pts, "acip.plan.transitions", state="DENIED", outcome="deny") == 1
    assert total(pts, "acip.policy.decisions", kind="plan", outcome="deny", rule="class_ceiling") == 1
    ages = {a["source"]: p.value for a, p in pts["acip.feed.dataset.age"]}
    assert "synthetic-advisories" in ages and all(v >= 0 for v in ages.values())
