"""Rolling baselines for AI agent counts: enough history or no verdict, flat histories, and nothing written."""
from datetime import UTC, datetime, timedelta

import pytest

from packages.aigov import baselines as B
from packages.aigov import demo, service
from packages.core.db import execute, scalar

NOON = datetime.now(UTC).replace(hour=12, minute=0, second=0, microsecond=0)


def test_assess_needs_history_and_handles_a_flat_one():
    assert B.assess([3] * 6, 500)["state"] == "insufficient_history"                     # a cold start is never "within range"
    flat = B.assess([10] * 7, 13)
    assert flat["state"] == "within_usual_range" and flat["flat_history"] is True and flat["upper"] == 13.0
    assert B.assess([10] * 7, 14)["state"] == "above_usual_range"
    assert B.assess([0] * 10, 3)["state"] == "within_usual_range" and B.assess([0] * 10, 4)["state"] == "above_usual_range"
    varied = B.assess([8, 12, 10, 9, 11, 10, 30], 20)                                    # one earlier spike does not move the median
    assert varied["median"] == 10 and varied["state"] == "above_usual_range" and varied["flat_history"] is False
    assert B.assess([100] * 7, 125)["state"] == "within_usual_range"                     # 10% floor on a large flat count


def _decide(c, tenant_id, agent, at, n, outcome="ALLOW", reason="within_delegation"):
    for i in range(n):
        execute(c, """INSERT INTO ai_decisions (tenant_id, request_id, request_digest, agent_ref, tool_ref, action, outcome, reason_codes,
                        policy_version, mode, decided_at, expires_at)
                      VALUES (:t, :r, 'test', :a, 'load-board', 'load.read', :o, CAST(:rc AS jsonb), 'test', 'SHADOW', :at, :at)""",
                t=tenant_id, r=f"b-{agent}-{at:%m%d}-{outcome}-{i}", a=agent, o=outcome, rc=f'["{reason}"]', at=at)


def test_an_agent_is_compared_with_its_own_earlier_days_and_a_new_one_gets_no_verdict(tenant_a, tenant_b):
    with tenant_a.conn() as c:
        for back in range(1, 10):                                                        # nine earlier days, about ten requests each
            _decide(c, tenant_a.id, "steady", NOON - timedelta(days=back), 10 + back % 2)
            _decide(c, tenant_a.id, "steady", NOON - timedelta(days=back), 1, "DENY", "budget_exhausted")
        _decide(c, tenant_a.id, "steady", NOON, 11)
        _decide(c, tenant_a.id, "steady", NOON, 9, "DENY", "destination_not_approved")
        for back in range(0, 3):
            _decide(c, tenant_a.id, "newcomer", NOON - timedelta(days=back), 400)
        usage = [{**demo._event(200 + i, "usage.recorded", NOON - timedelta(days=i), tokens=1000), "agent_ref": "steady"} for i in range(0, 9)]
        service.import_events(c, tenant_a.id, None, usage)
        before = {t: scalar(c, f"SELECT count(*) FROM {t}") for t in ("alerts", "ai_decisions", "audit_log", "outbox")}   # noqa: S608
    out = tenant_a.get("/ai/baselines", role="viewer").json()
    agents = {a["agent_ref"]: {m["metric"]: m for m in a["metrics"]} for a in out["agents"]}
    steady, new = agents["steady"], agents["newcomer"]
    assert steady["decisions"]["state"] == "above_usual_range" and steady["decisions"]["value"] == 20 and steady["decisions"]["history_days"] == 9
    assert steady["denied"]["state"] == "above_usual_range" and steady["denied"]["median"] == 1 and steady["denied"]["flat_history"] is True
    assert steady["denied"]["contributing"] == [{"reason": "destination_not_approved", "count": 9}]
    assert steady["tokens"]["state"] == "within_usual_range" and steady["tokens"]["history_days"] == 9
    # Two earlier days are not a baseline, however large today's number is.
    assert new["decisions"]["state"] == "insufficient_history" and new["decisions"]["history_days"] == 2 and new["decisions"]["value"] == 400
    assert out["partial_day"] is True and "not an alert" in out["note"] and out["baseline_version"] == B.BASELINE_VERSION
    with tenant_a.conn() as c:
        assert {t: scalar(c, f"SELECT count(*) FROM {t}") for t in before} == before                                       # noqa: S608
    # Totals are of every assessed agent; a cut answer says so, and the filter keeps only agents with a count above its range.
    assert (out["agents_total"], out["agents_above_usual_range"], out["complete"]) == (2, 1, True)
    cut = tenant_a.get("/ai/baselines", params={"limit": 1}).json()
    assert [a["agent_ref"] for a in cut["agents"]] == ["newcomer"] and cut["agents_total"] == 2 and cut["complete"] is False
    only = tenant_a.get("/ai/baselines", params={"above_only": "true", "limit": 1}).json()
    assert [a["agent_ref"] for a in only["agents"]] == ["steady"] and only["complete"] is True and only["above_only"] is True
    assert tenant_a.get("/ai/baselines", params={"limit": 0}).status_code == 422
    # A read that stops at its cap says so. An agent whose first day was not read gets no usual range instead of a
    # history of zeros, and an agent whose days were cut off is left out rather than judged on part of them.
    assert out["read_limits"] == {"agent_days": B.AGENT_DAYS, "agent_days_reached": False, "first_seen_agents": B.FIRST_SEEN, "first_seen_reached": False}
    with tenant_a.conn() as c, pytest.MonkeyPatch.context() as mp:
        mp.setattr(B, "FIRST_SEEN", 1)                                    # only "newcomer" (first by name) has its first day read
        capped = B.view(c)
        by = {a["agent_ref"]: {m["metric"]: m["state"] for m in a["metrics"]} for a in capped["agents"]}
        assert capped["complete"] is None and capped["read_limits"]["first_seen_reached"] is True
        assert set(by["steady"].values()) == {"insufficient_history"} and by["newcomer"]["decisions"] == "insufficient_history"
        mp.setattr(B, "FIRST_SEEN", 5000)
        mp.setattr(B, "AGENT_DAYS", 4)                                    # the decision counts are cut inside "steady"
        cut_days = B.view(c)
        assert cut_days["complete"] is None and cut_days["read_limits"]["agent_days_reached"] is True
        assert [a["agent_ref"] for a in cut_days["agents"]] == ["newcomer"]
    assert tenant_b.get("/ai/baselines").json()["agents"] == []
    assert tenant_a.get("/ai/baselines", params={"days": 365}).status_code == 422
