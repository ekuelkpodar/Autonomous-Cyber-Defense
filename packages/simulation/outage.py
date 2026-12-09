"""Random-outage model: a seeded Monte Carlo what-if over a dependency snapshot.

In each trial every asset fails independently with one probability the caller chose, and any node the
caller fixed as failed is down. A node is down when something it relies on through a non-redundant
relationship is down, and degraded when it is only reached through a redundant one. The probability is
an assumption typed in by a person, not an estimate of anything, so the result is a statement about the
declared network under that assumption. It predicts nothing and changes nothing.
"""
import math
import random
from typing import Any

from packages.network_science.snapshot import SNAPSHOT_VERSION, Snapshot

MODEL_VERSION = "dependency-outage-montecarlo-1.3"      # 1.1: assets assumed protected; 1.2: protection in part; 1.3: per asset
MAX_TRIALS = 10_000
MAX_NODE_TRIALS = 2_000_000            # assets x trials in one request
Z95 = 1.959963984540054
ASSUMPTIONS = [
    "Only declared dependencies exist; an undeclared dependency is invisible.",
    "Assets fail independently with the same probability, which the requester chose. Real failures are correlated and unequal.",
    "A service is down when any asset that supports it, or any service it depends on without redundancy, is down.",
    "A redundant dependency degrades the dependent instead of taking it down; redundancy is taken as declared.",
    "No time, recovery, partial capacity or attacker behaviour is modelled.",
    "An asset assumed protected fails less often by the effectiveness the requester chose (1 means never). That number is an "
    "assumption too; it is the same for every protected asset unless the requester gave one per asset.",
]


class RunTooLarge(Exception):
    def __init__(self, node_trials: int):
        super().__init__(f"{node_trials} asset-trials")
        self.node_trials = node_trials


def wilson(successes: int, n: int) -> list[float]:
    """95% Wilson score interval for a proportion."""
    if n == 0:
        return [0.0, 1.0]
    p = successes / n
    denom = 1 + Z95 ** 2 / n
    centre = (p + Z95 ** 2 / (2 * n)) / denom
    half = Z95 * math.sqrt(p * (1 - p) / n + Z95 ** 2 / (4 * n * n)) / denom
    return [round(max(0.0, centre - half), 6), round(min(1.0, centre + half), 6)]


def _quantile(sorted_values: list[int], q: float) -> int:
    return sorted_values[max(0, math.ceil(q * len(sorted_values)) - 1)]       # nearest rank


def propagate(hard: dict[str, list[str]], soft: dict[str, list[str]], failed: list[str]) -> tuple[set[str], set[str]]:
    """Down and degraded nodes for one set of failures. `hard` and `soft` map a node to its dependents."""
    down = set(failed)
    stack = list(failed)
    while stack:
        for dep in hard.get(stack.pop(), ()):
            if dep not in down:
                down.add(dep)
                stack.append(dep)
    degraded: set[str] = set()
    stack = [d for n in down for d in soft.get(n, ()) if d not in down]
    while stack:
        n = stack.pop()
        if n in degraded or n in down:
            continue
        degraded.add(n)
        stack.extend(hard.get(n, ()))
        stack.extend(soft.get(n, ()))
    return down, degraded


def run(s: Snapshot, *, trials: int, seed: int, asset_failure_probability: float, fixed_failures: list[str] | None = None,
        honor_redundancy: bool = True, max_node_trials: int | None = None, protected: list[str] | None = None,
        keep_trials: bool = False, protection_effectiveness: float = 1.0,
        effectiveness_by_asset: dict[str, float] | None = None) -> dict[str, Any]:
    fixed = sorted(set(fixed_failures or []))
    shielded = set(protected or [])
    missing = [f for f in fixed if f not in s.nodes] + sorted(p for p in shielded if s.nodes.get(p, {}).get("kind") != "asset")
    if shielded & set(fixed):
        raise ValueError("a node cannot be both fixed as failed and assumed protected")
    if missing:
        raise KeyError(missing[0])
    per_asset = dict(sorted((effectiveness_by_asset or {}).items()))
    if set(per_asset) - shielded or any(not 0.0 <= e <= 1.0 for e in per_asset.values()):
        raise ValueError("an effectiveness was given for an asset that is not protected, or is out of range")
    if not 1 <= trials <= MAX_TRIALS or not 0.0 <= asset_failure_probability <= 1.0 or not 0.0 <= protection_effectiveness <= 1.0:
        raise ValueError("trials or probability out of range")
    assets = sorted(n for n, a in s.nodes.items() if a["kind"] == "asset")
    services = sorted(n for n, a in s.nodes.items() if a["kind"] == "service")
    budget = MAX_NODE_TRIALS if max_node_trials is None else max_node_trials
    if len(assets) * trials > budget:
        raise RunTooLarge(len(assets) * trials)

    hard: dict[str, list[str]] = {}
    soft: dict[str, list[str]] = {}
    for src, dst, attrs in sorted(s.edges, key=lambda e: (e[0], e[1])):          # src relies on dst
        (soft if honor_redundancy and attrs.get("redundant") else hard).setdefault(dst, []).append(src)

    rng = random.Random(seed)                     # noqa: S311  a reproducible simulation, not a secret
    p = asset_failure_probability
    # A protected asset fails when its draw falls under the reduced chance. Using the asset's one draw for both
    # cases keeps runs paired: whatever fails with protection also fails without it.
    threshold = {a: p * (1.0 - per_asset.get(a, protection_effectiveness)) for a in shielded}
    down_count = dict.fromkeys(services, 0)
    degraded_count = dict.fromkeys(services, 0)
    per_trial: list[int] = []
    for _ in range(trials):
        # One draw per asset per trial in sorted order, protected or not, so two runs with the same seed see the
        # same failures everywhere else and can be compared trial by trial.
        draws = [(a, rng.random()) for a in assets]
        failed = fixed + [a for a, u in draws if u < threshold.get(a, p)]
        down, degraded = propagate(hard, soft, failed) if failed else (set(), set())
        n_down = 0
        for svc in services:
            if svc in down:
                down_count[svc] += 1
                n_down += 1
            elif svc in degraded:
                degraded_count[svc] += 1
        per_trial.append(n_down)

    in_order = list(per_trial)
    per_trial.sort()
    rows = [{"id": svc, "name": s.nodes[svc]["name"], "external_id": s.nodes[svc]["external_id"],
             "criticality": s.nodes[svc]["criticality"], "down_trials": down_count[svc], "degraded_trials": degraded_count[svc],
             "p_down": round(down_count[svc] / trials, 6), "p_down_interval": wilson(down_count[svc], trials),
             "p_degraded": round(degraded_count[svc] / trials, 6)} for svc in services]
    rows.sort(key=lambda r: (-r["down_trials"], -r["degraded_trials"], str(r["name"]), r["id"]))
    return {
        "model_version": MODEL_VERSION, "deterministic": True, "seed": seed, "trials": trials,
        "generator": "Python random.Random (Mersenne Twister), one draw per asset per trial in sorted id order",
        "parameters": {"asset_failure_probability": p, "honor_redundancy": honor_redundancy, "fixed_failures": fixed,
                       "protected": sorted(shielded), "protection_effectiveness": protection_effectiveness,
                       "protection_effectiveness_by_asset": per_asset},
        "snapshot": {"version": SNAPSHOT_VERSION, "sha256": s.sha256(), "nodes": len(s.nodes), "edges": len(s.edges),
                     "assets": len(assets), "services": len(services)},
        "services": rows,
        "services_down": {"mean": round(sum(per_trial) / trials, 6), "p50": _quantile(per_trial, 0.5), "p95": _quantile(per_trial, 0.95),
                          "max": per_trial[-1], "trials_with_none_down": per_trial.count(0)},
        "interval": "95% Wilson score interval on the share of trials; it reflects the number of trials only, not whether the assumptions hold",
        "assumptions": ASSUMPTIONS,
        "disclaimer": "A what-if under assumptions the requester chose. Not a prediction, not a probability of a real outage.",
        # Services down in each trial, in trial order. Only for callers that pair runs; never stored.
        **({"per_trial": in_order} if keep_trials else {}),
    }
