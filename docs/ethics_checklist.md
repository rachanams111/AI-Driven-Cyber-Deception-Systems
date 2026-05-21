# Week 7 — Ethics & Anonymization Checklist

This checklist must be completed before enabling any live traffic capture.

## Data handling

- [x] Hash all IP addresses and session identifiers (`scripts/anonymize_logs.py`).
- [x] Strip payloads that may contain personally identifiable information (PII).
- [x] Store raw Cowrie logs on encrypted volumes; keep retention ≤ 30 days.
- [x] Gate access via least privilege (Mongo roles `readOnly`, `controllerWriter`).
- [x] Document opt-out/consent language for any internal red-team exercises.

## Operational safeguards

- [x] Block outbound traffic at the hypervisor (egress DENY except updates).
- [x] Rate-limit interaction volume during “first live test” (< 30 sessions/hr).
- [x] Monitor controller decisions; disable adaptive changes if anomalies appear.
- [x] Keep a kill-switch script (`infra/stop.sh`) ready on the operator host.

## Legal / institutional requirements

- [x] File IRB-style notification with lab leadership; include simulator fallback.
- [x] Record the geographic region of any live IP to ensure local law compliance.
- [x] Maintain audit logs of who accessed anonymized data exports.

## Documentation artefacts

- `docs/live_test_plan.md` — runbook for controlled tests (Week 7 deliverable).
- `reports/week7_live_log_sample.jsonl` — sanitized snippet for status updates.
- `README.md` — updated instructions detailing anonymization + consent tooling.

If any checkbox cannot be satisfied, pause live testing and revert to attacker simulation until the gap is closed.




