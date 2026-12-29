"""Generated batches of AI events: however a sequence is cut into batches, the same records are left.

The example test in test_ai_governance.py fixes one batch. Here the events, their order, the repeats, the conflicts and
the cut points are drawn, and the reference is still the same sequence stored one event at a time in another tenant.
"""
import itertools
from datetime import UTC, datetime, timedelta

from hypothesis import HealthCheck, event, given, settings
from hypothesis import strategies as st

from packages.aigov import demo, service
from packages.core.audit import verify_chain
from packages.core.db import rows, scalar

KINDS = ("run.started", "tool.requested", "tool.result_observed", "run.ended")
AGENTS = ("dispatch-assistant", "not-in-inventory", "unknown", None)
RUNS = ("r0", "r1", None)

# One drawn event: which of four ids it uses, its kind, run, second, agent and whether it is unreadable. Few ids on
# purpose: the same id with the same content is a repeat, with other content a conflict.
drawn = st.tuples(st.integers(0, 3), st.sampled_from(KINDS), st.sampled_from(RUNS), st.integers(0, 40), st.sampled_from(AGENTS), st.integers(0, 9))
sequences = st.lists(drawn, min_size=1, max_size=10)
_example = itertools.count()


def _build(tag: str, t0: datetime, d) -> dict:
    n, kind, run, sec, agent, bad = d
    if bad == 0:
        return {"schema_version": demo.AI_EVENT_SCHEMA, "event_id": f"{tag}-bad-{n}"}                      # no source, kind or time
    e = {"schema_version": demo.AI_EVENT_SCHEMA, "event_id": f"{tag}-e{n}", "source_id": demo.SOURCE, "event_type": kind,
         "occurred_at": (t0 + timedelta(seconds=sec)).isoformat()}
    if run:
        e["run_id"] = f"{tag}-{run}"
    if agent:
        e["agent_ref"] = agent
    if kind == "tool.result_observed":
        e |= {"request_id": f"{tag}-obs-{n}", "destination_ref": "recipient-unknown"}
    return e


def _left(t, tag: str, t0: datetime):
    with t.conn() as c:
        runs = rows(c, """SELECT r.external_id, r.trace_id, a.external_id AS agent, r.agent_ref, r.task_ref, r.delegation_ref, r.parent_run_ref,
                                 r.started_at, r.ended_at, r.status, r.version
                          FROM ai_runs r LEFT JOIN ai_agents a ON a.id = r.agent_id WHERE r.external_id LIKE :p ORDER BY r.external_id""", p=tag + "-%")
        events = rows(c, """SELECT source_id, event_id, event_type, occurred_at, run_ref, request_id, agent_ref, body, content_sha256
                            FROM ai_events WHERE event_id LIKE :p ORDER BY source_id, event_id""", p=tag + "-%")
        # The seed dated each tenant's agents when it ran; only a time this sequence set is comparable.
        seen = rows(c, "SELECT external_id, last_seen_at FROM ai_agents WHERE last_seen_at >= :t ORDER BY external_id", t=t0)
        alerts = rows(c, "SELECT rule_id, severity, status, evidence->'events' AS events FROM alerts WHERE rule_id LIKE 'ai-01%' ORDER BY dedup_key")
        conflicts = scalar(c, "SELECT count(*) FROM audit_log WHERE action = 'ai.event.conflict'")
        quarantined = scalar(c, "SELECT count(*) FROM quarantine")
    return runs, events, seen, alerts, conflicts, quarantined


def _store(t, batches) -> dict:
    total = {"accepted": 0, "duplicates": 0, "conflicts": 0, "quarantined": 0}
    for batch in batches:
        with t.conn() as c:
            for k, v in service.import_events(c, t.id, None, batch).items():
                total[k] += v
    return total


@settings(max_examples=40, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(seq=sequences, cuts=st.sets(st.integers(1, 9)), again=st.booleans())
def test_however_a_sequence_is_cut_into_batches_the_same_records_are_left(tenant_a, tenant_b, seq, cuts, again):
    tag = f"g{next(_example)}"
    if tag == "g0":
        for t in (tenant_a, tenant_b):
            with t.conn() as c:
                demo.seed_freight(c, t.id, t.users["analyst"], "SHADOW")
    t0 = (datetime.now(UTC) + timedelta(minutes=5)).replace(microsecond=0)
    events = [_build(tag, t0, d) for d in seq]
    edges = [0, *sorted(c for c in cuts if c < len(events)), len(events)]
    batches = [events[a:b] for a, b in zip(edges, edges[1:], strict=False)]
    cut = _store(tenant_a, batches)                                       # as drawn: one batch, several, or one event each
    single = _store(tenant_b, [[e] for e in events])                      # the reference
    assert cut == single and sum(cut.values()) == len(events)
    for k in ("duplicates", "conflicts", "quarantined"):
        event(f"{k}: {'some' if cut[k] else 'none'}")
    event(f"batches: {'one' if len(batches) == 1 else 'several'}")
    assert _left(tenant_a, tag, t0) == _left(tenant_b, tag, t0)
    if again:
        # The whole sequence once more stores nothing: every event is a repeat, a conflict or unreadable again.
        before = _left(tenant_a, tag, t0)
        second = _store(tenant_a, [events])
        assert second["accepted"] == 0 and second["duplicates"] + second["conflicts"] + second["quarantined"] == len(events)
        after = _left(tenant_a, tag, t0)
        assert after[:4] == before[:4]
        _store(tenant_b, [events])                                        # keep the reference tenant's counts in step
    for t in (tenant_a, tenant_b):
        with t.conn() as c:
            assert verify_chain(c)["ok"] is True                              # each tenant's audit chain still verifies
