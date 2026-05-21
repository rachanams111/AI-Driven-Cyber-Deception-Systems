# Week 5 — Controller + Simulator Assumptions

## Goals

* Validate contextual bandit policies offline before exposing them to live attackers.
* Provide fast, deterministic reward signals so policy regressions are obvious.
* Document the modeling assumptions so we can tighten realism as real data becomes available.

## Synthetic attacker model

The simulator in `controller/simulator.py` implements a lightweight environment:

* **Contexts**: Eight base telemetry features (`duration`, `cmd_count`, `unique_cmds`, `downloads`, `reward_hint`, `cmd_rate`, `cmd_entropy`, `burstiness`) are sampled from a mixture of attacker archetypes (scanner, loiterer, downloader, credential hunter).
* **Action impact**: Each action (see `docs/action_space.md`) nudges the reward via a lookup table calibrated from Week 3/4 exploratory data. For example, `decoy:finance_drop` increases reward for “loiterer” contexts, whereas `latency:chaff` penalizes scanners.
* **Reward noise**: Gaussian noise (`σ=0.05`) plus a “surprise” spike (5% of sessions) mimic unpredictable human attackers.
* **Outcome logging**: Every episode is written to `reports/simulator_runs/*.jsonl` with the sampled context, action, reward, and whether the policy’s exploration bonus triggered.

## Offline workflow

1. `python controller/simulator.py --episodes 5000 --policy linucb`
2. Inspect the aggregate metrics printed to stdout (mean reward, regret estimate, action distribution).
3. Optionally replay the saved dataset through `controller/app.py` via `controller/simulate_replay.py --from-simulator`.

## Refinement plan

* Replace the handcrafted archetypes with replayed Cowrie sessions once we collect a few days of live data (Week 7).
* Fit per-action effect estimates via inverse propensity scoring to better align the simulator with observed behavior (Week 8 ablations).
* Incorporate sequential command embeddings (Week 9) so actions can depend on command trajectories instead of aggregate statistics.

Documenting these assumptions keeps the risks explicit: the simulator is intentionally optimistic and should only be used for regression testing and ablation sweeps, not as evidence of real-world performance.




