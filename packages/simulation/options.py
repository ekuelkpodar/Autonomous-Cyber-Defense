"""Which assets, if assumed protected, lower the simulated outage most?

Each option (one asset, or one pair of assets) is assumed protected and the random-outage model is rerun with
the same seed, so every option sees exactly the failures the baseline saw, minus the ones its protection
prevents. Single assets and pairs are searched exhaustively. Larger sets are only reached by a greedy sequence,
which is labelled as such: it is not proven to find the best set.

The ranking orders what-ifs under the requester's assumptions. It is not advice to act. How well a protection
works, for every asset or per asset, is an assumption, and so is a cost: the requester may state one per
asset in a unit of their choosing, and the ranking can then be ordered by reduction per unit of that cost.
No cost is ever read from anywhere else, and none is inferred.
"""
import math
from itertools import combinations
from typing import Any

from packages.network_science.snapshot import Snapshot
from packages.simulation import outage

MODEL_VERSION = "protection-options-1.3"      # 1.1: pairs, greedy, partial protection; 1.2: per-asset effectiveness, cost; 1.3: budget
COST_EPS = 1e-9                               # 0.1 + 0.2 must fit a budget of 0.3: sums of stated costs are compared with this slack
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


def _differ(a: list[int], b: list[int], wa: float = 1.0, wb: float = 1.0) -> bool:
    """Do two per-trial reductions differ, each multiplied by its weight (1, or 1/cost)?"""
    _, (lo, hi) = _mean_interval([x * wa - y * wb for x, y in zip(a, b, strict=True)])
    return lo > 0 or hi < 0


class _Runs:
    """Paired reruns of one what-if. Every call uses the same seed, trials and failure chance."""

    def __init__(self, s: Snapshot, effectiveness: dict[str, float], cost: dict[str, float], **kw: Any):
        self.s, self.kw, self.effectiveness, self.cost = s, kw, effectiveness, cost
        self.base = self._run([])
        self.base_trials: list[int] = self.base.pop("per_trial")

    def _run(self, protected: list[str]) -> dict[str, Any]:
        return outage.run(self.s, protected=protected, keep_trials=True,
                          effectiveness_by_asset={a: self.effectiveness[a] for a in protected if a in self.effectiveness}, **self.kw)

    def option(self, ids: tuple[str, ...]) -> dict[str, Any]:
        r = self._run(list(ids))
        per = r["per_trial"]
        diffs = [b - x for b, x in zip(self.base_trials, per, strict=True)]     # never negative: protection only removes failures
        mean, interval = _mean_interval(diffs)
        nodes = [self.s.nodes[i] for i in ids]
        cost = sum(self.cost[i] for i in ids) if all(i in self.cost for i in ids) else None
        return {"asset_ids": list(ids), "asset_id": ids[0] if len(ids) == 1 else None,
                "name": " + ".join(str(n["name"]) for n in nodes), "external_ids": [n["external_id"] for n in nodes],
                "external_id": nodes[0]["external_id"] if len(ids) == 1 else None,
                "criticality": nodes[0]["criticality"] if len(ids) == 1 else None,
                "services_down_mean": r["services_down"]["mean"], "reduction": round(mean, 6), "reduction_interval": interval,
                "assumed_cost": cost, "reduction_per_cost": None if cost is None else round(mean / cost, 9),
                "trials_changed": sum(1 for d in diffs if d), "_d": diffs}


def _weight(o: dict[str, Any], per_cost: bool) -> float:
    return 1.0 / o["assumed_cost"] if per_cost else 1.0


def _order(options: list[dict[str, Any]], per_cost: bool) -> None:
    measure = "reduction_per_cost" if per_cost else "reduction"
    options.sort(key=lambda o: (-o[measure], o["name"], o["asset_ids"]))
    for i, o in enumerate(options):
        nxt = options[i + 1] if i + 1 < len(options) else None
        o["distinguishable_from_next"] = None if nxt is None else _differ(o["_d"], nxt["_d"], _weight(o, per_cost), _weight(nxt, per_cost))
        o["rank"] = i + 1


def rank(s: Snapshot, *, trials: int, seed: int, asset_failure_probability: float, fixed_failures: list[str] | None = None,
         honor_redundancy: bool = True, candidates: list[str] | None = None, max_node_trials: int | None = None,
         set_size: int = 1, protection_effectiveness: float = 1.0, greedy_steps: int = 0,
         effectiveness_by_asset: dict[str, float] | None = None, cost_by_asset: dict[str, float] | None = None,
         order_by: str = "reduction", cost_budget: float | None = None) -> dict[str, Any]:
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
    effectiveness = dict(sorted((effectiveness_by_asset or {}).items()))
    cost = dict(sorted((cost_by_asset or {}).items()))
    per_cost = order_by == "reduction_per_cost"
    if order_by not in ("reduction", "reduction_per_cost") or (set(effectiveness) | set(cost)) - set(chosen):
        raise ValueError("unknown order, or an effectiveness or cost for an asset that is not a candidate")
    if any(not 0.0 <= e <= 1.0 for e in effectiveness.values()) or any(not c > 0 for c in cost.values()):
        raise ValueError("an effectiveness or cost is out of range")
    if (per_cost or cost_budget is not None) and set(chosen) - set(cost):
        raise ValueError("ordering by reduction per cost, or a budget, needs an assumed cost for every candidate")
    if cost_budget is not None and not cost_budget > 0:
        raise ValueError("a budget must be positive")
    sets = [(c,) for c in chosen] + (list(combinations(chosen, 2)) if set_size == 2 else [])
    steps = min(greedy_steps, len(chosen))
    greedy_runs = sum(len(chosen) - i for i in range(steps))
    budget = outage.MAX_NODE_TRIALS if max_node_trials is None else max_node_trials
    work = (len(sets) + greedy_runs + 1) * len(assets) * trials
    if len(sets) > MAX_CANDIDATES or work > budget:
        raise outage.RunTooLarge(work)

    runs = _Runs(s, effectiveness, cost, trials=trials, seed=seed, asset_failure_probability=asset_failure_probability, fixed_failures=sorted(fixed),
                 honor_redundancy=honor_redundancy, max_node_trials=budget, protection_effectiveness=protection_effectiveness)
    evaluated = [runs.option(ids) for ids in sets]
    single = {o["asset_id"]: o["reduction"] for o in evaluated if o["asset_id"]}
    # Without a budget: sets of exactly the size asked for. With one: every single asset and pair that fits it,
    # ranked together, because a pair can be out of reach where one of its assets is not.
    options = [o for o in evaluated if (len(o["asset_ids"]) == set_size if cost_budget is None else o["assumed_cost"] <= cost_budget + COST_EPS)]
    over_budget = 0 if cost_budget is None else len(evaluated) - len(options)
    for o in options:
        if len(o["asset_ids"]) == 2:           # how far the pair is from the sum of its two single effects
            o["beyond_sum_of_singles"] = round(o["reduction"] - sum(single[i] for i in o["asset_ids"]), 6)
    _order(options, per_cost)

    greedy = None
    if steps:
        picked: tuple[str, ...] = ()
        sequence = []
        zero = [0] * trials
        now, now_d = 0.0, zero                 # the reduction of the set taken so far
        stopped = None
        for _ in range(steps):
            trial_sets = []
            spent = sum(cost[i] for i in picked) if cost_budget is not None else 0.0
            for c in chosen:
                if c in picked or (cost_budget is not None and spent + cost[c] > cost_budget + COST_EPS):
                    continue
                o = runs.option(tuple(sorted((*picked, c)))) | {"_added": c}
                # What this asset adds to the set so far, per trial; per unit of its own assumed cost when ordered so.
                o["_gain_d"] = [x - y for x, y in zip(o["_d"], now_d, strict=True)]
                o["_w"] = 1.0 / cost[c] if per_cost else 1.0
                o["_gain"] = (o["reduction"] - now) * o["_w"]
                trial_sets.append(o)
            if not trial_sets:
                stopped = "no remaining asset fits the budget"
                break
            trial_sets.sort(key=lambda o: (-o["_gain"], str(s.nodes[o["_added"]]["name"]), o["_added"]))
            best, runner = trial_sets[0], trial_sets[1] if len(trial_sets) > 1 else None
            picked = tuple(sorted((*picked, best["_added"])))
            now, now_d = best["reduction"], best["_d"]
            sequence.append({"step": len(picked), "added_asset_id": best["_added"], "added_name": s.nodes[best["_added"]]["name"],
                             "protected_so_far": list(picked), "services_down_mean": best["services_down_mean"],
                             "reduction": best["reduction"], "reduction_interval": best["reduction_interval"],
                             "assumed_cost": best["assumed_cost"],
                             "runner_up_name": runner and s.nodes[runner["_added"]]["name"],
                             "distinguishable_from_runner_up": None if runner is None else _differ(
                                 best["_gain_d"], runner["_gain_d"], best["_w"], runner["_w"])})
        greedy = {"steps": sequence, "stopped": stopped,
                  "method": ("At each step the single asset that lowers the outage most per unit of its assumed cost" if per_cost else
                             "At each step the single asset that lowers the outage most") + ", given the assets already taken, is added. "
                            "This is not proven to find the best set: assets that only help together can be missed."}
    for o in options:
        del o["_d"]
    kinds = "single asset(s)" if set_size == 1 else "pair(s) of assets"
    if cost_budget is not None:
        kinds = ("single asset(s)" if set_size == 1 else "single asset(s) and pair(s)") + " whose assumed cost fits the budget"
    return {
        "model_version": MODEL_VERSION, "based_on": outage.MODEL_VERSION, "deterministic": True, "seed": seed, "trials": trials,
        "parameters": runs.base["parameters"] | {"protected": [], "set_size": set_size, "greedy_steps": steps, "order_by": order_by,
                                                 "cost_budget": cost_budget, "protection_effectiveness_by_asset": effectiveness,
                                                 "assumed_cost_by_asset": cost},
        "snapshot": runs.base["snapshot"],
        "baseline": {"services_down": runs.base["services_down"]},
        "objective": ("mean number of services down per trial; lower is better. " + (
            "Ordered by reduction per unit of the cost the requester assumed for each asset; the unit is theirs and is not interpreted. "
            if per_cost else "Ordered by reduction alone. ")
            + "No effort or criticality is weighed, and no cost other than one the requester stated."),
        "search": f"exhaustive over {len(options)} {kinds}; larger combinations are not searched exhaustively and effects do not simply add up",
        "options": options,
        "over_budget": over_budget,
        "no_effect": sum(1 for o in options if o["trials_changed"] == 0),
        "greedy": greedy,
        "interval": "95% normal-approximation interval on the paired per-trial difference; it reflects the number of trials only, "
                    "not whether the assumptions hold. Where an option is not distinguishable from the next, their order is not meaningful.",
        "assumptions": outage.ASSUMPTIONS,
        "disclaimer": "An ordering of what-ifs under assumptions the requester chose. Not a prediction and not a recommendation "
                      "to act; nothing in the platform acts on it.",
    }
