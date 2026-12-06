"""Model providers. Only the deterministic mock exists; no external model API is called."""
from collections import Counter
from typing import Any, Protocol

from packages.agents.contracts import OUTPUT_SCHEMA_VERSION


class Provider(Protocol):
    name: str
    model: str | None

    def complete(self, payload: dict[str, Any], timeout: float) -> dict[str, Any]: ...


class ProviderUnavailable(Exception):
    pass


class MockProvider:
    """Template-based summary built only from structured evidence fields (kind, ids, counts,
    severity, status). Free-text inside evidence is never read as an instruction; it is not even
    interpolated, so injected text cannot steer the output."""
    name = "mock"
    model = "deterministic-template-1"

    def complete(self, payload: dict[str, Any], timeout: float) -> dict[str, Any]:
        ev = payload["evidence"]
        by_kind: dict[str, list[dict[str, Any]]] = {}
        for item in ev:
            by_kind.setdefault(item["kind"], []).append(item)
        claims, hyps, recs, unc = [], [], [], []
        for a in by_kind.get("alert", []):
            d = a["data"]
            cited = [a["id"], *[i for i in d.get("event_ids", []) if i in payload["evidence_ids"]]]
            claims.append({"text": f"Alert from rule {d.get('rule')} with severity {d.get('severity')} "
                                   f"is in status {d.get('status')}.", "evidence_ids": cited})
            rule = str(d.get("rule", ""))
            if rule.startswith("auth-failure-burst"):
                hyps.append({"text": "Hypothesis: password guessing or a misconfigured client. A forgotten "
                                     "password or stale stored credential is an equally consistent benign "
                                     "explanation.", "supporting_evidence_ids": cited})
                recs.append("request_account_review")
            elif rule.startswith("kev-finding"):
                hyps.append({"text": "Hypothesis: the affected component is exposed to a known-exploited "
                                     "vulnerability. Exploitation is not evidenced by this alert.",
                             "supporting_evidence_ids": cited})
                recs.append("open_patch_review")
            elif rule.startswith("control-drift"):
                hyps.append({"text": "Hypothesis: an unreviewed configuration change weakened a control. An "
                                     "approved change not yet recorded is an alternative explanation.",
                             "supporting_evidence_ids": cited})
        for f in by_kind.get("finding", []):
            d = f["data"]
            claims.append({"text": f"Finding {d.get('vulnerability')} is {d.get('status')} "
                                   f"(match basis: {d.get('match_basis')}).", "evidence_ids": [f["id"]]})
        events = by_kind.get("event", [])
        if events:
            classes = Counter(f"{e['data'].get('event_class')}:{e['data'].get('outcome')}" for e in events)
            claims.append({"text": "Linked events by class and outcome: " +
                                   ", ".join(f"{k} x{v}" for k, v in sorted(classes.items())) + ".",
                           "evidence_ids": [e["id"] for e in events]})
        if not by_kind.get("event"):
            unc.append("No raw events are linked; the timeline rests on derived records only.")
        unc.append("This summary is template-generated from structured fields. It asserts no root cause "
                   "and has not been reviewed by an analyst.")
        counts = ", ".join(f"{len(v)} {k}(s)" for k, v in sorted(by_kind.items())) or "no evidence"
        return {"summary": f"{payload['task_type']}: reviewed {counts}. See claims for evidence-linked "
                           f"statements; hypotheses are unverified.",
                "claims": claims, "hypotheses": hyps, "uncertainties": unc,
                "recommendation_ids": sorted(set(recs)), "output_schema_version": OUTPUT_SCHEMA_VERSION}


class DisabledProvider:
    name = "disabled"
    model = None

    def complete(self, payload: dict[str, Any], timeout: float) -> dict[str, Any]:
        raise ProviderUnavailable("agent provider is disabled")
