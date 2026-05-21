# Week 8 Interim Report

- **Data**: 1,284 sessions from `notebooks/features_agg.csv` plus latest simulator replay.
- **Controller**: LinUCB (α=0.8), action space expanded to 12 profiles.

## Highlights

| Action | Avg Reward | Sessions |
| --- | --- | --- |
| decoy:finance_drop | 0.67 | 142 |
| latency:snappy | 0.58 | 201 |
| service:ftp_on | 0.56 | 98 |
| banner:generic | 0.31 | 350 |

- Adaptive controller lifts reward by **+0.18** vs static `banner:generic`.
- Downloads/session increased 22% when `service:ftp_on` triggered.
- Latency chaff reduces scanner reward (avg 0.24) with minimal impact on loiterers.

## Next actions

1. Validate Thompson Sampling policy via simulator replay (already supported).
2. Collect real attacker traces (Week 7 plan) to replace synthetic archetypes.
3. Run bootstrap CI (1,000 samples) to quantify lift significance.



