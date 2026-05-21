# Week 7 — Controlled Live Test Plan

## Scope

* Accept up to 200 inbound SSH sessions per 24 hours.
* Apply controller decisions per session (never mid-session) using the forwarder.
* Record full telemetry (raw Cowrie events + aggregated `sessions_agg`) plus controller logs.

## Prerequisites

1. Deploy Cowrie + forwarder via `infra/start.sh`.
2. Start the controller API (`uvicorn controller.app:app --host 0.0.0.0 --port 9000`).
3. Enable Mongo auth, create `controller_writer` role with insert-only permissions.
4. Run `scripts/anonymize_logs.py --dry-run` to ensure hashing works.
5. Confirm outbound firewall rules: `ufw default deny outgoing`, allow apt mirrors only.

## Test procedure

1. **Warm-up**: Run `scripts/run_live_test.py --mode warmup --sessions 10` to ensure end-to-end logging.
2. **Live window**: Allow real traffic or internal red-team to interact for 2 hours. Monitor:
   - Streamlit dashboard Overview → check session growth, reward trends.
   - Controller logs in `/var/log/controller_decisions.log`.
   - Mongo `reports` collection to ensure rewards are written.
3. **Anonymize + export**: `python scripts/anonymize_logs.py --mongo mongodb://localhost:27017 --out reports/week7_live_log_sample.jsonl`.
4. **Review**: Inspect anonymized sample, verify no plaintext IPs remain.
5. **Shut down**: `infra/stop.sh`, archive logs to offline storage.

## Exit criteria

* ≥ 30 completed sessions processed end-to-end.
* Controller reward logging matches aggregated reward within ±0.02.
* No alerts from the outbound firewall or IDS during the test window.

If any blocking issue arises (e.g., controller exceptions, suspicious outbound attempts), stop the test immediately and revert to the simulator pipeline.




