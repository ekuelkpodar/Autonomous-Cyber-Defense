"""Model providers. Only the deterministic mock exists; no external model API is called."""
from collections import Counter
from string import Formatter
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
        if payload["task_type"] == "grounded_answer":
            return self._grounded(payload)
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


    GROUNDED = {
        "asset": "Asset {external_id} is a {asset_type} in environment {environment}, criticality {criticality}, "
                 "internet exposed: {internet_exposed}.",
        "alert": "An alert from rule {rule_id} (version {rule_version}) on asset {asset} has severity {severity} "
                 "and status {status}.",
        "finding": "Finding {vulnerability} on asset {asset} is {status} (match basis: {match_basis}; listed in KEV: {kev_listed}).",
        "advisory": "Advisory {external_id} (namespace {namespace}) is in the loaded reference data; listed in KEV: {kev_listed}; "
                    "CVSS score: {cvss_score}. The loaded data is a subset, and this record alone does not say whether you are affected.",
        "dependency": "According to declared dependencies, {services_count} service(s) rely on asset {asset}, directly or through "
                      "other services: {services} ({listed} listed). An undeclared dependency is not shown.",
        "control": "Control {control_ref} of {framework} {framework_version} is in the catalog (label: {data_label}). Its "
                   "status is derived from evidence on the Controls page and is not restated here.",
        "obligation": "Obligation {obligation_ref} (version {obligation_version}, kind {kind}) has applicability "
                      "{applicability} (label: {data_label}).",
        "evidence": "An evidence item classified {classification}, collected at {collected_at}, has SHA-256 {sha256}.",
        "incident": "An incident has status {status} and severity {severity}.",
        "event": "An event from {source} of class {event_class} with outcome {outcome} was observed at {observed_at} "
                 "on asset {asset}.",
    }

    def _grounded(self, payload: dict[str, Any]) -> dict[str, Any]:
        """One sentence per record, filled from structured fields only. The question is not read."""
        class Blank(dict):
            def __missing__(self, key: str) -> str:
                return "not recorded"
        def facts(e: dict[str, Any]) -> list[dict[str, Any]]:
            # The fields the sentence was filled from, as structured assertions the server can check one by one.
            names = [f for _, f, _, _ in Formatter().parse(self.GROUNDED[e["kind"]]) if f]
            return [{"evidence_id": e["id"], "field": f, "value": e["data"][f], "record_digest": e["digest"]}
                    for f in dict.fromkeys(names) if isinstance(e["data"].get(f), (str, int, float, bool))]
        claims = [{"text": self.GROUNDED[e["kind"]].format_map(Blank(e["data"])), "evidence_ids": [e["id"]], "assertions": facts(e)}
                  for e in payload["evidence"] if e["kind"] in self.GROUNDED]
        return {"summary": f"{len(claims)} matching record(s) restated.", "claims": claims, "hypotheses": [],
                "uncertainties": ["Each sentence restates one record. Records that do not contain the question's words "
                                  "were not read, so this is not a complete account."],
                "recommendation_ids": [], "output_schema_version": OUTPUT_SCHEMA_VERSION}


class DisabledProvider:
    name = "disabled"
    model = None

    def complete(self, payload: dict[str, Any], timeout: float) -> dict[str, Any]:
        raise ProviderUnavailable("agent provider is disabled")
