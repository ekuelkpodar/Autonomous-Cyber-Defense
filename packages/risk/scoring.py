"""Explainable priority score. A heuristic for ordering review work: not a probability and not
a financial estimate. Deterministic for a given input and model version."""
import math
from dataclasses import dataclass
from typing import Any

MODEL_VERSION = "priority-heuristic-1.0"
WEIGHTS = {"severity": 0.25, "exploitability": 0.25, "asset_criticality": 0.20,
           "exposure": 0.15, "control_gap": 0.15}
MIN_COVERAGE = 0.5  # below this share of weight, no score is produced


@dataclass(frozen=True)
class RiskInputs:
    cvss_score: float | None = None          # 0..10
    epss: float | None = None                # 0..1
    criticality: int | None = None           # owner-defined 1..5
    internet_exposed: bool | None = None     # verified inventory only; None = unknown
    control_gap: float | None = None         # 0..1 from reviewed evidence; None = not assessed
    kev_listed: bool = False


def _known(v: float | None) -> bool:
    """A value that is not a number (NaN, infinity) is a missing input, not a severity."""
    return v is not None and math.isfinite(v)


def normalize(i: RiskInputs) -> dict[str, float | None]:
    return {
        "severity": None if not _known(i.cvss_score) else min(max(i.cvss_score / 10.0, 0.0), 1.0),
        "exploitability": None if not _known(i.epss) else min(max(i.epss, 0.0), 1.0),
        "asset_criticality": None if i.criticality is None else min(max((i.criticality - 1) / 4.0, 0.0), 1.0),
        # Unknown exposure is not confirmed exposure and not confirmed absence.
        "exposure": None if i.internet_exposed is None else (1.0 if i.internet_exposed else 0.2),
        "control_gap": None if not _known(i.control_gap) else min(max(i.control_gap, 0.0), 1.0),
    }


def score(i: RiskInputs) -> dict[str, Any]:
    comps = normalize(i)
    present = {k: v for k, v in comps.items() if v is not None}
    missing = sorted(k for k, v in comps.items() if v is None)
    coverage = round(sum(WEIGHTS[k] for k in present), 4)
    if coverage >= MIN_COVERAGE:
        value = round(100.0 * sum(WEIGHTS[k] * v for k, v in present.items()) / coverage, 2)
    else:
        value = None
    if value is None:
        uncertainty = "insufficient_data"
    elif coverage >= 0.85:
        uncertainty = "low"
    elif coverage >= 0.65:
        uncertainty = "medium"
    else:
        uncertainty = "high"
    # EPSS values are small: two decimals would print 0.004 as 0.00, a number that was not the one used.
    parts = [f"{k}={v:.4f} (weight {WEIGHTS[k]:.2f})" if k == "exploitability" else f"{k}={v:.2f} (weight {WEIGHTS[k]:.2f})"
             for k, v in present.items()]
    explanation = (
        f"Priority {value} from {', '.join(parts)}; weights renormalized over {coverage:.0%} coverage."
        if value is not None else
        f"No score: only {coverage:.0%} of weighted inputs are available (minimum {MIN_COVERAGE:.0%})."
    )
    if missing:
        explanation += f" Missing inputs: {', '.join(missing)}."
    if i.kev_listed:
        explanation += " KEV-listed: escalation flag set (flag only; it does not change the score)."
    return {
        "score": value, "model_version": MODEL_VERSION, "components": comps, "weights": WEIGHTS,
        "coverage": coverage, "missing_inputs": missing, "kev_flag": i.kev_listed,
        "uncertainty": uncertainty, "explanation": explanation,
    }
