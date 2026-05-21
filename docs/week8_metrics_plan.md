# Week 8 — Metrics & Ablation Plan

## Metrics

* **Engagement time** — median + tail of session duration.
* **Command richness** — unique commands per session, entropy.
* **Payload capture** — downloads per session.
* **Controller lift** — reward difference between adaptive policy and static baselines.

## Ablations

1. **Adaptive vs Static**: Compare LinUCB / Thompson policy to two baselines:
   - `baseline:static_default` — always `banner:generic`.
   - `baseline:random` — choose uniformly.
2. **Policy variants**:
   - `LinUCB` (α=0.8)
   - `BayesianLinearThompson` (β=0.5)
   - `NeuralPolicy` (1 hidden layer, ReLU) — optional, trained via simulator.

## Notebook workflow

* Notebook: `notebooks/week8_metrics.ipynb`
* Data sources:
  - `notebooks/features_agg.csv`
  - `reports/simulator_runs/latest.jsonl`
  - Mongo `honeypot.sessions_agg` (via connection string input)
* Outputs:
  - `reports/week8_action_perf.png`
  - `reports/week8_ablation_summary.json`

## Statistical treatment

* Use bootstrap (1,000 resamples) to produce 95% CI for engagement lift.
* Use Welch’s t-test for reward difference vs baseline.
* Flag “insufficient sample” if < 30 sessions per action.

These steps satisfy the Week 8 deliverables and feed directly into the Week 9 controller improvements.




