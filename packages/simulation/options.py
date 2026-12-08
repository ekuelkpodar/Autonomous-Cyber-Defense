"""Which single asset, if assumed protected, lowers the simulated outage most?

Every asset in turn is assumed protected and the random-outage model is rerun with the same seed, so each
option sees exactly the failures the baseline saw, minus that asset's. The search is exhaustive over single
assets. It does not search combinations, and two protections do not simply add up.

The ranking orders what-ifs under the requester's assumptions. It is not advice to act, it weighs no cost,
and "protected" means the mitigation works perfectly, which is an assumption as well.
"""
import math
from typing import Any

from packages.network_science.snapshot import Snapshot
from packages.simulation import outage

MODEL_VERSION = "protection-options-1.0"
MAX_CANDIDATES = 200


def _mean_interval(diffs: list[int]) -> tuple[float, list[float]]:
    """Mean of paired per-trial differences with a 95% normal-approximation interval."""
    n = len(diffs)
    mean = sum(diffs) / n
    if n < 2:
        return mean, [mean, mean]
    sd = math.sqrt(sum((d - mean) ** 2 for d in diffs) / (n - 1))
    half = outage.Z95 * sd / math.sqrt(n)
    return mean, [round(mean - half, 6), round(mean + half, 6)]


def rank(s: Snapshot, *, trials: int, seed: int, asset_failure_probability: float, fixed_failures: list[str] | None = None,
         honor_redundancy: bool = True, candidates: list[str] | None = None, max_node_trials: int | None = None) -> dict[str, Any]:
    assets = sorted(n for n, a in s.nodes.items() if a["kind"] == "asset")
    fixed = set(fixed_failures or [])
    chosen = sorted(set(candidates)) if candidates else [a for a in assets if a not in fixed]
    bad = [c for c in chosen if s.nodes.get(c, {}).get("kind") != "asset"]
    if bad:
        raise KeyError(bad[0])
    if fixed & set(chosen):
        raise ValueError("a node cannot be both fixed as failed and a candidate for protection")
    if len(chosen) > MAX_CANDIDATES:
        raise outage.RunTooLarge(len(chosen) * len(assets) * trials)
    budget = outage.MAX_NODE_TRIALS if max_node_trials is None else max_node_trials
    cost = (len(chosen) + 1) * len(assets) * trials
    if cost > budget:
        raise outage.RunTooLarge(cost)

    def one(protected: list[str]) -> dict[str, Any]:
        return outage.run(s, trials=trials, seed=seed, asset_failure_probability=asset_failure_probability,
                          fixed_failures=sorted(fixed), honor_redundancy=honor_redundancy, protected=protected,
                          max_node_trials=budget, keep_trials=True)

    base = one([])
    base_trials = base.pop("per_trial")
    options = []
    for c in chosen:
        r = one([c])
        per = r["per_trial"]
        diffs = [b - x for b, x in zip(base_trials, per, strict=True)]       # never negative: protecting removes failures only
        mean, interval = _mean_interval(diffs)
        options.append({"asset_id": c, "name": s.nodes[c]["name"], "external_id": s.nodes[c]["external_id"],
                        "criticality": s.nodes[c]["criticality"], "services_down_mean": r["services_down"]["mean"],
                        "reduction": round(mean, 6), "reduction_interval": interval,
                        "trials_changed": sum(1 for d in diffs if d), "_per": per})
    options.sort(key=lambda o: (-o["reduction"], str(o["name"]), o["asset_id"]))
    for i, o in enumerate(options):
        nxt = options[i + 1] if i + 1 < len(options) else None
        if nxt is None:
            o["distinguishable_from_next"] = None
        else:
            _, (lo, hi) = _mean_interval([b - a for a, b in zip(o["_per"], nxt["_per"], strict=True)])
            o["distinguishable_from_next"] = lo > 0 or hi < 0
        o["rank"] = i + 1
    for o in options:
        del o["_per"]
    return {
        "model_version": MODEL_VERSION, "based_on": outage.MODEL_VERSION, "deterministic": True, "seed": seed, "trials": trials,
        "parameters": base["parameters"], "snapshot": base["snapshot"],
        "baseline": {"services_down": base["services_down"]},
        "objective": "mean number of services down per trial; lower is better. No cost, effort or criticality is weighed.",
        "search": f"exhaustive over {len(chosen)} single asset(s); combinations are not searched and effects do not simply add up",
        "options": options,
        "no_effect": sum(1 for o in options if o["trials_changed"] == 0),
        "interval": "95% normal-approximation interval on the paired per-trial difference; it reflects the number of trials only, "
                    "not whether the assumptions hold. Where an option is not distinguishable from the next, their order is not meaningful.",
        "assumptions": outage.ASSUMPTIONS,
        "disclaimer": "An ordering of what-ifs under assumptions the requester chose. Not a prediction and not a recommendation "
                      "to act; nothing in the platform acts on it.",
    }
