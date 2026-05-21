# AI-driven Cyber Deception Systems

Adaptive honeypot stack that rotates banners, services, latency profiles, and decoy files on a per-session basis using contextual bandit policies (LinUCB or Thompson Sampling).

## Quick Start

1. **Infra + Honeypot**
   ```bash
   cd infra
   ./start.sh            # boot Mongo, Cowrie, forwarder
   ```
2. **Controller API**
   ```bash
   uvicorn controller.app:app --host 0.0.0.0 --port 9000
   ```
3. **Simulator (optional regression)**
   ```bash
   python controller/simulator.py --episodes 5000 --policy linucb --save-model
   python controller/simulate_replay.py --simulator-log reports/simulator_runs/<latest>.jsonl
   ```
4. **Streamlit Dashboard**
   ```bash
   streamlit run ui/streamlit_app.py
   ```
5. **Anonymize for sharing**
   ```bash
   python scripts/anonymize_logs.py --mongo mongodb://localhost:27017 --out reports/week7_live_log_sample.jsonl
   ```

## Deliverables by Week

| Week | Focus | Key Artefacts |
| --- | --- | --- |
| 5 | Controller design + simulator | `controller/simulator.py`, `docs/action_space.md`, `docs/simulator_overview.md` |
| 6 | API + honeypot integration | `controller/app.py`, `infra/forwarder/forwarder.py` (runtime action writer) |
| 7 | Ethics + controlled live tests | `docs/ethics_checklist.md`, `docs/live_test_plan.md`, `scripts/anonymize_logs.py`, `scripts/run_live_test.py` |
| 8 | Metrics + ablations | `docs/week8_metrics_plan.md`, `notebooks/week8_metrics.ipynb`, `reports/week8_action_perf.*` |
| 9 | Controller improvements | Thompson policy option, expanded action space, decoy orchestration |
| 10 | Robustness & adversarial tests | `scripts/robustness_tests.py`, `scripts/adversarial_redteam.py`, `docs/robustness_plan.md` |
| 11 | Polish & demo | Enhanced Streamlit UI, README instructions, docker-compose packaging |

## Components

- `controller/` — FastAPI service exposing `/decide` + `/report`, contextual bandit policies, offline simulator.
- `infra/forwarder/` — Watches Cowrie logs, aggregates sessions, requests actions, applies runtime profiles (banners, services, decoys, latency).
- `scripts/` — Utilities for anonymization, adversarial testing, synthetic attackers, fake log injection.
- `ui/` — Streamlit dashboard showing engagement metrics, attack map, controller telemetry, ethics checklist.
- `docs/` — Action space definition, simulator assumptions, ethics/robustness plans.

## Testing & Validation

- **Offline**: `python controller/simulator.py --episodes 2000 --policy thompson`.
- **Live test (Week 7)**: `python scripts/run_live_test.py --sessions 50`, then anonymize logs.
- **Robustness (Week 10)**: `python scripts/robustness_tests.py --nmap-target 127.0.0.1 -p 2222`.
- **Adversarial**: `python scripts/adversarial_redteam.py --episodes 200`.

## Notes

- Feature schema is centralized in `controller/feature_schema.json`.
- Runtime honeypot artifacts (banners, fingerprints, decoys) land in `honeypot/runtime/*` via forwarder.
- All sensitive exports must run through `scripts/anonymize_logs.py` before sharing.

