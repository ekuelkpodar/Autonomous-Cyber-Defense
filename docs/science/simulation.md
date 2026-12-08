# Simulation: the random-outage what-if

Status: first slice (M4.1). Tested on small hand-checked networks and the demo tenant. No model here has
been calibrated against real outages, and none should be read as a forecast.

## The model (`dependency-outage-montecarlo-1.1`)

Input: the tenant's dependency snapshot (see [network-science.md](network-science.md)), a chance that an
asset is down, a number of trials and a seed. Optionally, nodes fixed as failed in every trial and,
since 1.1, assets assumed protected, which never fail in the run.

Each trial:

1. Every asset is down independently with the given chance. Fixed failures are down.
2. A node is **down** if something it relies on through a non-redundant relationship is down.
3. A node is **degraded** if it is not down but relies, through a redundant relationship or through a
   degraded node, on something that is down.

Output per service: the share of trials in which it was down and degraded, with a 95% Wilson interval
for the first. Overall: mean, median, 95th percentile and maximum number of services down in a trial.

## What the numbers are

- The chance is typed in by the requester. It is an assumption, not a measurement, so every output is
  conditional on it.
- The interval describes sampling error from the number of trials only. It says nothing about whether
  the assumptions hold.
- Assets are independent and identical in the model. Real failures share causes (a site, a supplier, a
  change) and differ by asset; the model has none of that.
- No time: no recovery, no duration, no partial capacity. No attacker.
- Redundancy is taken as declared.

## Reproducibility

A run stores its request, seed, model version, the snapshot version and digest, the assumptions and the
full result in `risk_scenarios`, and writes a `simulation.run` audit entry. The generator is Python's
`random.Random`; draws happen in sorted asset order, one per asset per trial, so the same seed on the
same snapshot gives the same result (tested). Reading a run compares the stored snapshot digest with
the tenant's current network and reports `network_unchanged`; it does not rerun anything.

## Comparing two runs

`GET /api/v1/simulations/compare?a=&b=` reads two stored runs and reruns nothing. Before any number it
says what differed:

- **Paired**: same network digest, seed, trials, model and failure chance. Every asset then had the same
  draw in both runs (a protected asset still consumes its draw), so the differences come only from what
  was fixed or protected. This is how to look at a mitigation: run a baseline, run it again with the
  same seed and the assets assumed protected, compare.
- **Not paired**: the difference also contains sampling noise; the comparison shows whether the two
  intervals overlap.
- **Different network**: the comparison says so, because the difference then mixes two changes.

"Protected" means the mitigation works perfectly. That is an assumption, and the comparison is a
difference between two what-ifs, not a forecast of what a real change would do.

## Limits

| Limit | Value | Above it |
|---|---|---|
| Trials | 10,000 | rejected (422) |
| Assets × trials | 2,000,000 | 413 `simulation_too_large`; nothing computed |
| Snapshot | 5,000 nodes, 20,000 edges | 413 `network_too_large` |

Timing, one run on the development container: 1,600 assets, 1,250 trials (the full budget) took 0.23 s.

## API

- `POST /api/v1/simulations/outage` (`risk.simulate`: analyst, tenant administrator).
- `GET /api/v1/simulations`, `GET /api/v1/simulations/{id}`, `GET /api/v1/simulations/compare` (`tenant.read`). The list also shows runs of
  the older deterministic scenario model.

## Not built

Correlated failures, per-asset probabilities, recovery time, cost, partly effective mitigations,
more than two runs side by side, sensitivity analysis, percolation thresholds, any attack-path or adversary model, and
any digital twin beyond the snapshot digest.

## Ranking single protections

`POST /api/v1/simulations/protection-options` (model `protection-options-1.0`) assumes each asset protected in
turn, reruns the outage what-if with the same seed, and orders the assets by how much the mean number of
services down per trial falls. Because the seed is shared, each option sees exactly the baseline's failures
minus that asset's, so the per-trial difference is never negative.

- **Search:** exhaustive over single assets (at most 200 candidates, and at most 2,000,000 asset-trials in
  all; over that it is refused). Combinations are not searched, and two protections do not simply add up.
- **Objective:** mean services down per trial. No cost, effort or criticality is weighed.
- **Uncertainty:** a 95% normal-approximation interval on the paired difference. In a check over 200 seeds
  on a network with known answers the interval covered the exact value 94 to 96.5% of the time. Each option
  also says whether it is distinguishable from the next one; where it is not, the order means nothing.
- **What it is not:** a recommendation or a prediction. "Protected" is a mitigation that works perfectly. It
  creates no plan and changes no score or alert. The ranking is recorded like any run.
