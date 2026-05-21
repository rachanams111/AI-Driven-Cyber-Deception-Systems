# Week 10 — Robustness & Adversarial Test Plan

## Objectives

1. Measure how closely each honeypot profile matches real OS fingerprints using `scripts/robustness_tests.py`.
2. Stress the controller with adaptive attackers (`scripts/adversarial_redteam.py`) to confirm exploration still happens.
3. Ensure the honeypot cannot be abused as an outbound pivot; validate egress blocks.

## Test matrix

| Test | Tooling | Expected Output |
| --- | --- | --- |
| Fingerprint similarity | `python scripts/robustness_tests.py --nmap-target 127.0.0.1 -p 2222` | JSON report with Nmap OS guess, cosine similarity vs target |
| Adaptive attacker | `python scripts/adversarial_redteam.py --episodes 200` | Log of cumulative reward vs random baseline |
| Outbound enforcement | `infra/forwarder/forwarder.py` log watching + `iptables -L` snapshots | Evidence that outbound connections are blocked |

## Reporting

* Save all reports under `reports/week10_*`.
* Summaries go into the README “Robustness” section with mitigation notes.

## Risks

* Nmap may not run inside minimal containers — fallback is the simulator-based fingerprint scoring built into the script.
* Adaptive attacker script could spam the controller if misconfigured; keep `episodes` small during validation.

Always run these tests against staging endpoints first. Once results look sane, re-run weekly as regressions tests.




