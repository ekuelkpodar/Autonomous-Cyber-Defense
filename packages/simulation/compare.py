"""Two recorded outage runs side by side. Pure arithmetic on stored results: nothing is rerun.

The comparison says what differed between the runs before it shows any number, because a difference in
results only speaks about a changed assumption when everything else was the same.
"""
from typing import Any

MODEL_FAMILY = "dependency-outage-montecarlo-"
_SAME = ("asset_failure_probability", "honor_redundancy", "fixed_failures", "protected", "protection_effectiveness",
         "protection_effectiveness_by_asset")


def _head(run: dict[str, Any]) -> dict[str, Any]:
    r = run["result"]
    return {"id": run["id"], "name": run["name"], "created_at": run.get("created_at"), "model_version": r["model_version"],
            "seed": r["seed"], "trials": r["trials"], "snapshot_sha256": r["snapshot"]["sha256"],
            "snapshot_version": r["snapshot"].get("version"),
            "parameters": {k: r["parameters"].get(k, []) if k in ("fixed_failures", "protected")
                           else r["parameters"].get(k, 1.0) if k == "protection_effectiveness"      # runs before 1.2: always fully effective
                           else r["parameters"].get(k, {}) if k == "protection_effectiveness_by_asset"   # runs before 1.3: none
                           else r["parameters"].get(k) for k in _SAME}}


def compare(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    ha, hb = _head(a), _head(b)
    # Digests of different snapshot versions cannot be compared: the answer is then unknown, not "different".
    same_version = ha["snapshot_version"] == hb["snapshot_version"]
    same_network = ha["snapshot_sha256"] == hb["snapshot_sha256"] if same_version else None
    same_draws = bool(same_network) and ha["seed"] == hb["seed"] and ha["trials"] == hb["trials"] and ha["model_version"] == hb["model_version"]
    changed = sorted(k for k in _SAME if ha["parameters"][k] != hb["parameters"][k])
    # With the same network, seed, trials and model, every asset gets the same draw in both runs. If the failure
    # chance is also the same, the two runs differ only in what was fixed or protected, trial by trial.
    paired = same_draws and "asset_failure_probability" not in changed
    sa = {s["id"]: s for s in a["result"]["services"]}
    sb = {s["id"]: s for s in b["result"]["services"]}
    rows = []
    for sid in sorted(set(sa) | set(sb)):
        x, y = sa.get(sid), sb.get(sid)
        row: dict[str, Any] = {"id": sid, "name": (x or y)["name"], "criticality": (x or y)["criticality"],
                               "p_down_a": x and x["p_down"], "p_down_b": y and y["p_down"], "difference": None, "intervals_overlap": None}
        if x and y:
            row["difference"] = round(y["p_down"] - x["p_down"], 6)
            (lo_a, hi_a), (lo_b, hi_b) = x["p_down_interval"], y["p_down_interval"]
            row["intervals_overlap"] = not (hi_a < lo_b or hi_b < lo_a)
        rows.append(row)
    rows.sort(key=lambda r: (-(abs(r["difference"]) if r["difference"] is not None else -1), str(r["name"]), r["id"]))
    ma, mb = a["result"]["services_down"]["mean"], b["result"]["services_down"]["mean"]
    if same_network is None:
        reading = ("The two runs recorded the network with different snapshot versions, so it is not known whether the declared "
                   "network was the same. Treat a difference as possibly mixing a change in the network with the change in assumptions.")
    elif not same_network:
        reading = ("The declared network differed between the two runs, so a difference mixes the change in the network with the "
                   "change in assumptions. Run both on the same network to compare assumptions.")
    elif paired:
        reading = ("Same network, seed, trials and failure chance: every asset had the same draw in both runs, so the differences come "
                   "from what was fixed or protected" + (f" ({', '.join(changed)})" if changed else "; nothing was changed") + ". "
                   "They are still conditional on the model's assumptions.")
    else:
        reading = ("The runs used different draws (seed, trials, model or failure chance differ), so a difference also contains "
                   "sampling noise. Where the two intervals overlap, the runs do not tell the services apart.")
    return {"a": ha, "b": hb, "same_network": same_network, "paired": paired, "changed_parameters": changed,
            "services": rows, "services_down_mean": {"a": ma, "b": mb, "difference": round(mb - ma, 6)},
            "reading": reading,
            "disclaimer": "A comparison of two what-ifs under assumptions their requesters chose. Not a forecast of the effect of a real change."}
