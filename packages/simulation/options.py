"""Which assets, if assumed protected, lower the simulated outage most?

Each option (one asset, or one pair of assets) is assumed protected and the random-outage model is rerun with
the same seed, so every option sees exactly the failures the baseline saw, minus the ones its protection
prevents. Single assets and pairs are searched exhaustively. Larger sets are only reached by a greedy sequence,
which is labelled as such: it is not proven to find the best set.

The ranking orders what-ifs under the requester's assumptions. It is not advice to act, it weighs no cost,
and how well a protection works is an assumption as well.
"""
import math
from itertools import combinations
from typing import Any

from packages.network_science.snapshot import Snapshot
from packages.simulation import outage

MODEL_VERSION = "protection-options-1.1"      # 1.1: pairs, a greedy sequence, protection that works in part
MAX_CANDIDATES = 200                          # options evaluated in one exhaustive ranking
MAX_GREEDY_STEPS = 5


def _mean_interval(diffs: list[int]) -> tuple[float, list[float]]:
    """Mean of paired per-trial differences with a 95% normal-approximation interval."""
    n = len(diffs)
    mean = sum(diffs) / n
    if n < 2:
        return mean, [mean, mean]
    sd = math.sqrt(sum((d - mean) ** 2 for d in diffs) / (n - 1))
    half = outage.Z95 * sd / math.sqrt(n)
    return mean, [round(mean - half, 6), round(mean + half, 6)]


def _differ(a: list[int], b: list[int]) -> bool:
    _, (lo, hi) = _mean_interval([y - x for x, y in zip(a, b, strict=True)])
    return lo > 0 or hi < 0


class _Runs:
    """Paired reruns of one what-if. Every call uses the same seed, trials and failure chance."""

    def __init__(self, s: Snapshot, **kw: Any):
        self.s, self.kw = s, kw
        self.base = self._run([])
        self.base_trials: list[int] = self.base.pop("per_trial")

    def _run(self, protected: list[str]) -> dict[str, Any]:
        return outage.run(self.s, protected=protected, keep_trials=True, **self.kw)

    def option(self, ids: tuple[str, ...]) -> dict[str, Any]:
        r = self._run(list(ids))
        per = r["per_trial"]
        diffs = [b - x for b, x in zip(self.base_trials, per, strict=True)]     # never negative: protection only removes failures
        mean, interval = _mean_interval(diffs)
        nodes = [self.s.nodes[i] for i in ids]
        return {"asset_ids": list(ids), "asset_id": ids[0] if len(ids) == 1 else None,
                "name": " + ".join(str(n["name"]) for n in nodes), "external_ids": [n["external_id"] for n in nodes],
                "external_id": nodes[0]["external_id"] if len(ids) == 1 else None,
                "criticality": nodes[0]["criticality"] if len(ids) == 1 else None,
                "services_down_mean": r["services_down"]["mean"], "reduction": round(mean, 6), "reduction_interval": interval,
                "trials_changed": sum(1 for d in diffs if d), "_per": per}


def _order(options: list[dict[str, Any]]) -> None:
    options.sort(key=lambda o: (-o["reduction"], o["name"], o["asset_ids"]))
    for i, o in enumerate(options):
        nxt = options[i + 1] if i + 1 < len(options) else None
        o["distinguishable_from_next"] = None if nxt is None else _differ(o["_per"], nxt["_per"])
        o["rank"] = i + 1


def rank(s: Snapshot, *, trials: int, seed: int, asset_failure_probability: float, fixed_failures: list[str] | None = None,
         honor_redundancy: bool = True, candidates: list[str] | None = None, max_node_trials: int | None = None,
         set_size: int = 1, protection_effectiveness: float = 1.0, greedy_steps: int = 0) -> dict[str, Any]:
    assets = sorted(n for n, a in s.nodes.items() if a["kind"] == "asset")
    fixed = set(fixed_failures or [])
    chosen = sorted(set(candidates)) if candidates else [a for a in assets if a not in fixed]
    bad = [c for c in chosen if s.nodes.get(c, {}).get("kind") != "asset"]
    if bad:
        raise KeyError(bad[0])
    if fixed & set(chosen):
        raise ValueError("a node cannot be both fixed as failed and a candidate for protection")
    if set_size not in (1, 2) or not 0 <= greedy_steps <= MAX_GREEDY_STEPS:
        raise ValueError("set size or greedy steps out of range")
    sets = [(c,) for c in chosen] + (list(combinations(chosen, 2)) if set_size == 2 else [])
    steps = min(greedy_steps, len(chosen))
    greedy_runs = sum(len(chosen) - i for i in range(steps))
    budget = outage.MAX_NODE_TRIALS if max_node_trials is None else max_node_trials
    cost = (len(sets) + greedy_runs + 1) * len(assets) * trials
    if len(sets) > MAX_CANDIDATES or cost > budget:
        raise outage.RunTooLarge(cost)

    runs = _Runs(s, trials=trials, seed=seed, asset_failure_probability=asset_failure_probability, fixed_failures=sorted(fixed),
                 honor_redundancy=honor_redundancy, max_node_trials=budget, protection_effectiveness=protection_effectiveness)
    evaluated = [runs.option(ids) for ids in sets]
    single = {o["asset_id"]: o["reduction"] for o in evaluated if o["asset_id"]}
    options = [o for o in evaluated if len(o["asset_ids"]) == set_size]
    for o in options:
        if set_size == 2:           # how far the pair is from the sum of its two single effects
            o["beyond_sum_of_singles"] = round(o["reduction"] - sum(single[i] for i in o["asset_ids"]), 6)
    _order(options)

    greedy = None
    if steps:
        picked: tuple[str, ...] = ()
        sequence = []
        for _ in range(steps):
            trial_sets = [runs.option(tuple(sorted((*picked, c)))) | {"_added": c} for c in chosen if c not in picked]
            trial_sets.sort(key=lambda o: (-o["reduction"], str(s.nodes[o["_added"]]["name"]), o["_added"]))
            best, runner = trial_sets[0], trial_sets[1] if len(trial_sets) > 1 else None
            picked = tuple(sorted((*picked, best["_added"])))
            sequence.append({"step": len(picked), "added_asset_id": best["_added"], "added_name": s.nodes[best["_added"]]["name"],
                             "protected_so_far": list(picked), "services_down_mean": best["services_down_mean"],
                             "reduction": best["reduction"], "reduction_interval": best["reduction_interval"],
                             "runner_up_name": runner and s.nodes[runner["_added"]]["name"],
                             "distinguishable_from_runner_up": None if runner is None else _differ(best["_per"], runner["_per"])})
        greedy = {"steps": sequence,
                  "method": "At each step the single asset that lowers the outage most, given the assets already taken, is added. "
                            "This is not proven to find the best set: assets that only help together can be missed."}
    for o in options:
        del o["_per"]
    kinds = "single asset(s)" if set_size == 1 else "pair(s) of assets"
    return {
        "model_version": MODEL_VERSION, "based_on": outage.MODEL_VERSION, "deterministic": True, "seed": seed, "trials": trials,
        "parameters": runs.base["parameters"] | {"protected": [], "set_size": set_size, "greedy_steps": steps},
        "snapshot": runs.base["snapshot"],
        "baseline": {"services_down": runs.base["services_down"]},
        "objective": "mean number of services down per trial; lower is better. No cost, effort or criticality is weighed.",
        "search": f"exhaustive over {len(options)} {kinds}; larger combinations are not searched exhaustively and effects do not simply add up",
        "options": options,
        "no_effect": sum(1 for o in options if o["trials_changed"] == 0),
        "greedy": greedy,
        "interval": "95% normal-approximation interval on the paired per-trial difference; it reflects the number of trials only, "
                    "not whether the assumptions hold. Where an option is not distinguishable from the next, their order is not meaningful.",
        "assumptions": outage.ASSUMPTIONS,
        "disclaimer": "An ordering of what-ifs under assumptions the requester chose. Not a prediction and not a recommendation "
                      "to act; nothing in the platform acts on it.",
    }
