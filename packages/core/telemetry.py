"""OpenTelemetry traces and metrics.

Off unless ACIP_OTEL_ENDPOINT is set: without it every call here is a no-op and nothing leaves the
process. With it, spans and metrics are sent over OTLP/HTTP to that endpoint (an OpenTelemetry
Collector the operator runs).

What may go into telemetry is deliberately narrow, because it leaves the platform's access
control: route templates, HTTP method and status, outbox topic, policy rule names, counts and
durations. Never request or response bodies, query strings, tokens, user identifiers, e-mail
addresses, asset names or event payloads. Metrics carry no tenant identifier at all; spans may carry
the tenant's UUID. `ALLOWED_ATTRIBUTES` is the whole list, and anything else is dropped.
"""
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

from opentelemetry import trace
from opentelemetry.metrics import CallbackOptions, Observation
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import MetricReader
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, SimpleSpanProcessor, SpanExporter
from opentelemetry.trace import SpanKind, Status, StatusCode
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator

ALLOWED_ATTRIBUTES = frozenset({
    "http.request.method", "http.route", "http.response.status_code", "status_class",
    "acip.request_id", "acip.tenant_id", "acip.outbox.message_id", "acip.outbox.attempt",
    "topic", "outcome", "kind", "rule", "status", "source", "state", "provider",
})
# name -> (instrument type, unit, description). The only instruments that exist.
COUNTERS = {
    "acip.http.server.requests": ("{request}", "API requests by method, route template and status class"),
    "acip.policy.decisions": ("{decision}", "Policy decisions by kind (permission, plan), outcome and rule"),
    "acip.import.records": ("{record}", "Imported records by import kind and outcome (accepted, duplicate, quarantined)"),
    "acip.outbox.messages": ("{message}", "Outbox messages processed by topic and outcome"),
    "acip.feed.syncs": ("{sync}", "Reference feed syncs by source and status"),
    "acip.plan.transitions": ("{transition}", "Action plan state changes by new state and decision (allow, deny)"),
    "acip.agent.runs": ("{run}", "Agent gateway runs by provider and status (completed, review_required)"),
    "acip.agent.tokens": ("{token}", "Tokens the agent gateway accounted for, by provider (an estimate for the mock provider)"),
    "acip.exports": ("{export}", "Evidence exports by outcome (created, failed)"),
}
HISTOGRAMS = {
    "acip.http.server.duration": ("ms", "API request duration"),
    "acip.outbox.handler.duration": ("ms", "Time a worker spent handling one outbox message"),
    "acip.outbox.lag": ("s", "Time from queuing an outbox message to finishing it. For topic graph.project "
                             "this is the graph projection delay; for detect.events the detection delay"),
}
GAUGES = {
    "acip.outbox.backlog": ("{message}", "Outbox messages waiting or in progress, by topic and status"),
    "acip.outbox.oldest.age": ("s", "Age of the oldest waiting outbox message, by topic"),
    "acip.feed.dataset.age": ("s", "Time since the newest loaded dataset of each reference source was retrieved"),
}
_propagator = TraceContextTextMapPropagator()
_lock = threading.Lock()


class _State:
    def __init__(self) -> None:
        self.tracer: Any = None
        self.instruments: dict[str, Any] = {}
        self.providers: tuple[Any, ...] = ()
        self.backlog: Callable[[], list[dict[str, Any]]] | None = None
        self.feeds: Callable[[], list[dict[str, Any]]] | None = None


_state = _State()


def _clean(attrs: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in attrs.items() if k in ALLOWED_ATTRIBUTES and v is not None}


def enabled() -> bool:
    return _state.tracer is not None


def configure(service_name: str, span_exporter: SpanExporter | None, metric_reader: MetricReader | None,
              batch: bool = True) -> None:
    """Install providers. Called once at process start (or by tests with in-memory exporters).
    The providers are private to this module rather than the process-wide OpenTelemetry globals,
    so nothing else in the process emits through them by accident."""
    with _lock:
        shutdown()
        resource = Resource.create({"service.name": service_name})
        tp = TracerProvider(resource=resource)
        if span_exporter is not None:
            tp.add_span_processor(BatchSpanProcessor(span_exporter) if batch else SimpleSpanProcessor(span_exporter))
        mp = MeterProvider(resource=resource, metric_readers=[metric_reader] if metric_reader else [])
        meter = mp.get_meter("acip")
        inst: dict[str, Any] = {}
        for name, (unit, desc) in COUNTERS.items():
            inst[name] = meter.create_counter(name, unit=unit, description=desc)
        for name, (unit, desc) in HISTOGRAMS.items():
            inst[name] = meter.create_histogram(name, unit=unit, description=desc)
        meter.create_observable_gauge("acip.outbox.backlog", callbacks=[_observe_backlog],
                                      unit=GAUGES["acip.outbox.backlog"][0], description=GAUGES["acip.outbox.backlog"][1])
        meter.create_observable_gauge("acip.outbox.oldest.age", callbacks=[_observe_oldest],
                                      unit=GAUGES["acip.outbox.oldest.age"][0], description=GAUGES["acip.outbox.oldest.age"][1])
        meter.create_observable_gauge("acip.feed.dataset.age", callbacks=[_observe_feeds],
                                      unit=GAUGES["acip.feed.dataset.age"][0], description=GAUGES["acip.feed.dataset.age"][1])
        _state.instruments, _state.providers = inst, (tp, mp)
        _state.tracer = tp.get_tracer("acip")


def configure_from_settings(settings: Any, service_name: str) -> bool:
    """OTLP/HTTP export if an endpoint is configured; otherwise stay off. Returns whether it is on."""
    endpoint = (settings.otel_endpoint or "").rstrip("/")
    if not endpoint:
        return False
    from opentelemetry.exporter.otlp.proto.http.metric_exporter import OTLPMetricExporter
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader
    reader = PeriodicExportingMetricReader(OTLPMetricExporter(endpoint=f"{endpoint}/v1/metrics"),
                                           export_interval_millis=settings.otel_metric_interval_seconds * 1000)
    configure(service_name, OTLPSpanExporter(endpoint=f"{endpoint}/v1/traces"), reader)
    return True


def shutdown() -> None:
    """Flush and stop. Safe to call when telemetry is off."""
    providers, _state.providers = _state.providers, ()
    _state.tracer, _state.instruments = None, {}
    for p in providers:
        try:
            p.shutdown()
        except Exception:  # noqa: BLE001, S110 - telemetry must never break the caller
            pass


def flush() -> None:
    for p in _state.providers:
        p.force_flush()


def set_backlog_source(fn: Callable[[], list[dict[str, Any]]] | None) -> None:
    """``fn`` returns rows {topic, status, messages, oldest_age_seconds}: aggregates, no tenant."""
    _state.backlog = fn


def set_feed_source(fn: Callable[[], list[dict[str, Any]]] | None) -> None:
    """``fn`` returns rows {source, age_seconds}: shared reference data, no tenant."""
    _state.feeds = fn


def use_database(engine: Any) -> None:
    """Read the gauges from this database. Both queries return aggregates without any tenant."""
    from sqlalchemy import text

    def read(sql: str) -> list[dict[str, Any]]:
        with engine.connect() as conn:
            return [dict(r) for r in conn.execute(text(sql)).mappings().all()]
    set_backlog_source(lambda: read("SELECT * FROM outbox_stats()"))
    set_feed_source(lambda: read("SELECT source_id AS source, extract(epoch FROM now() - max(retrieved_at))::float8 "
                                 "AS age_seconds FROM reference_datasets GROUP BY source_id"))


def _safe(fn: Callable[[], list[dict[str, Any]]] | None) -> list[dict[str, Any]]:
    if fn is None:
        return []
    try:
        return fn()
    except Exception:  # noqa: BLE001 - a failed observation is a gap in the series, not an error for the caller
        return []


def _backlog_rows() -> list[dict[str, Any]]:
    return _safe(_state.backlog)


def _observe_feeds(_: CallbackOptions) -> list[Observation]:
    return [Observation(float(r["age_seconds"]), {"source": r["source"]})
            for r in _safe(_state.feeds) if r["age_seconds"] is not None]


def _observe_backlog(_: CallbackOptions) -> list[Observation]:
    return [Observation(int(r["messages"]), {"topic": r["topic"], "status": r["status"]}) for r in _backlog_rows()]


def _observe_oldest(_: CallbackOptions) -> list[Observation]:
    return [Observation(float(r["oldest_age_seconds"]), {"topic": r["topic"]})
            for r in _backlog_rows() if r["status"] == "pending" and r["oldest_age_seconds"] is not None]


def count(name: str, n: int = 1, **attrs: Any) -> None:
    inst = _state.instruments.get(name)
    if inst is not None and n:
        inst.add(n, _clean(attrs))


def record(name: str, value: float, **attrs: Any) -> None:
    inst = _state.instruments.get(name)
    if inst is not None:
        inst.record(value, _clean(attrs))


class _NoSpan:
    trace_id: str | None = None

    def set(self, **attrs: Any) -> None:
        pass

    def rename(self, name: str) -> None:
        pass

    def fail(self, error_type: str) -> None:
        pass


class _Span(_NoSpan):
    def __init__(self, span: Any) -> None:
        self._span = span
        self.trace_id = format(span.get_span_context().trace_id, "032x")

    def set(self, **attrs: Any) -> None:
        for k, v in _clean(attrs).items():
            self._span.set_attribute(k, v)

    def rename(self, name: str) -> None:
        self._span.update_name(name)

    def fail(self, error_type: str) -> None:
        """Only the exception's class name: messages can contain data."""
        self._span.set_status(Status(StatusCode.ERROR, error_type))


@contextmanager
def span(name: str, kind: str = "internal", traceparent: str | None = None, **attrs: Any) -> Iterator[_NoSpan]:
    """A span, or a no-op when telemetry is off. Exceptions pass through and mark the span failed."""
    tracer = _state.tracer
    if tracer is None:
        yield _NoSpan()
        return
    ctx = _propagator.extract({"traceparent": traceparent}) if traceparent else None
    kinds = {"server": SpanKind.SERVER, "consumer": SpanKind.CONSUMER, "internal": SpanKind.INTERNAL}
    with tracer.start_as_current_span(name, context=ctx, kind=kinds[kind], attributes=_clean(attrs),
                                      record_exception=False, set_status_on_exception=False) as s:
        wrapped = _Span(s)
        try:
            yield wrapped
        except Exception as e:
            wrapped.fail(type(e).__name__)
            raise


def current_traceparent() -> str | None:
    """The W3C traceparent of the span in progress, to hand to work that continues elsewhere."""
    if _state.tracer is None:
        return None
    carrier: dict[str, str] = {}
    _propagator.inject(carrier)
    return carrier.get("traceparent")


def current_trace_id() -> str | None:
    ctx = trace.get_current_span().get_span_context()
    return format(ctx.trace_id, "032x") if ctx.is_valid else None
