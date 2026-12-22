"""Rule quality estimated from analyst dispositions.

What this can and cannot say:
* It uses the latest label of each labelled alert. Earlier labels stay on record.
* It measures the share of labelled alerts judged true positive. It cannot measure what a rule
  missed: activity that never raised an alert has no label, so there is no recall figure.
* Analysts label the alerts they open, which is not a random sample, and a label is one person's
  judgement. Every share therefore carries its sample size and a 95% Wilson interval, and is flagged
  as insufficient below ``MIN_LABELS``.
* A threshold can only be evaluated upwards: alerts below the current threshold were never raised.
"""
import math
from typing import Any

from sqlalchemy import Connection

from packages.core.db import rows
from packages.detection import rules as R

EVALUATION_VERSION = "rule-evaluation-1.0"
MIN_LABELS = 30
DISPOSITIONS = ("true_positive", "false_positive", "benign")
CAVEATS = [
    "Only alerts that were raised and then judged are counted; missed activity is not measured (no recall).",
    "Judged alerts are the ones analysts chose to look at, not a random sample.",
    f"Fewer than {MIN_LABELS} judged alerts is too few to act on; the interval shows how uncertain the share is.",
    "'benign' means the activity was real but expected; it is counted as not a true positive.",
]


def wilson(successes: int, n: int, z: float = 1.96) -> tuple[float, float] | None:
    """95% Wilson score interval for a proportion; None when there is nothing to estimate from."""
    if n <= 0:
        return None
    p = successes / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return max(0.0, round(centre - half, 4)), min(1.0, round(centre + half, 4))


def summarize(labels: list[str]) -> dict[str, Any]:
    n = len(labels)
    counts = {d: labels.count(d) for d in DISPOSITIONS}
    tp = counts["true_positive"]
    interval = wilson(tp, n)
    return {"labelled": n, **counts,
            "true_positive_share": round(tp / n, 4) if n else None,
            "true_positive_share_interval_95": list(interval) if interval else None,
            "sufficient": n >= MIN_LABELS}


SWEEP_STEPS = 12


def threshold_sweep(labelled: list[tuple[int, str]], current: int, max_steps: int = SWEEP_STEPS) -> list[dict[str, Any]]:
    """For each candidate threshold at or above the current one: which labelled alerts would still
    have been raised, and what share of those were true positives. ``labelled`` is (peak, label)."""
    if not labelled:
        return []
    top = max(p for p, _ in labelled)
    total_tp = sum(1 for _, d in labelled if d == "true_positive")
    out = []
    for t in range(current, min(top, current + max_steps - 1) + 1):
        kept = [d for p, d in labelled if p >= t]
        s = summarize(kept)
        out.append({"threshold": t, "is_current": t == current, "alerts_kept": len(kept),
                    "true_positives_kept": s["true_positive"], "true_positives_dropped": total_tp - s["true_positive"],
                    "not_true_positive_kept": len(kept) - s["true_positive"],
                    "true_positive_share": s["true_positive_share"],
                    "true_positive_share_interval_95": s["true_positive_share_interval_95"],
                    "sufficient": s["sufficient"]})
    return out


def evaluate_rules(conn: Connection) -> dict[str, Any]:
    latest = rows(conn, """SELECT DISTINCT ON (l.alert_id) l.alert_id, l.rule_id, l.rule_version, l.disposition, l.features
                           FROM alert_labels l ORDER BY l.alert_id, l.created_at DESC, l.id DESC""")
    totals = {(r["rule_id"], r["rule_version"]): r["n"] for r in rows(
        conn, "SELECT rule_id, rule_version, count(*) AS n FROM alerts GROUP BY 1, 2")}
    current = {r.id: r for r in R.RULES}
    keys = sorted(set(totals) | {(x["rule_id"], x["rule_version"]) for x in latest} | {(r.id, r.version) for r in R.RULES})
    items = []
    for rule_id, version in keys:
        mine = [x for x in latest if (x["rule_id"], x["rule_version"]) == (rule_id, version)]
        rule = current.get(rule_id)
        item: dict[str, Any] = {
            "rule_id": rule_id, "rule_version": version, "title": rule.title if rule else None,
            "is_current_version": bool(rule and rule.version == version),
            "alerts": totals.get((rule_id, version), 0), **summarize([x["disposition"] for x in mine])}
        item["unlabelled"] = max(item["alerts"] - item["labelled"], 0)
        if rule_id == R.AUTH_BURST.id and item["is_current_version"]:
            peaks = [(int(x["features"]["peak_count"]), x["disposition"]) for x in mine
                     if isinstance(x["features"].get("peak_count"), int)]
            item["threshold"] = {"parameter": "failures within 10 minutes", "current": R.AUTH_BURST_THRESHOLD,
                                 "labels_with_measurement": len(peaks),
                                 "sweep": threshold_sweep(peaks, R.AUTH_BURST_THRESHOLD),
                                 # The comparison covers a fixed number of steps; a higher measured peak is said, not passed over.
                                 "highest_measured": max((p for p, _ in peaks), default=None),
                                 "sweep_complete": not peaks or max(p for p, _ in peaks) < R.AUTH_BURST_THRESHOLD + SWEEP_STEPS,
                                 "note": "Only thresholds at or above the current one can be evaluated: alerts below it "
                                         f"were never raised. At most {SWEEP_STEPS} thresholds are compared. "
                                         "This table does not change the rule."}
        items.append(item)
    return {"evaluation_version": EVALUATION_VERSION, "min_labels": MIN_LABELS, "items": items, "caveats": CAVEATS}
