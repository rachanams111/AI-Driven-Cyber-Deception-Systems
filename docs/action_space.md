# Action Space Definition

This document enumerates the concrete deception actions that the controller can take as of Week&nbsp;9. Each action maps to a small, deterministic set of changes inside the Cowrie honeypot container. These profiles are also encoded inside `infra/forwarder/forwarder.py`, so they can be applied automatically each time a session receives a new configuration.

| Action ID | Description | Honeypot Effect | Notes |
| --- | --- | --- | --- |
| `banner:generic` | Minimal SSH banner that looks like an embedded device | Writes `/cowrie/runtime/banner.txt` | Low-risk default for noisy scans |
| `banner:os_hint` | Verbose banner leaking fake OS/version | Same as above with vendor-style metadata | Designed to entice exploratory attackers |
| `service:ftp_on` | Enables an FTP honeypot container sidecar | Writes `/cowrie/runtime/services.json` with FTP enabled | Forwarder restarts FTP sidecar if available |
| `service:ftp_off` | Disables FTP surface | Updates runtime services file | Helps test action impact |
| `service:http_echo` | Exposes a simple HTTP echo service | Adds HTTP config to runtime file | Useful for ablations |
| `fingerprint:linux` | Cowrie pretends to be Ubuntu 22.04 | Updates `/cowrie/runtime/fingerprint.json` | Used in robustness tests |
| `fingerprint:windows` | Pretends to be Server 2019 | Same as above | Drives OS-hint experiments |
| `filesystem:noisy_logs` | Injects fake auth logs and cron artifacts | Creates files under `/cowrie/share/decoys` | Forces attackers into reconnaissance |
| `decoy:finance_drop` | Places fake finance spreadsheets in `/home/admin/docs` | Copies templates from `honeypot/decoys` | Track download attempts for reward shaping |
| `decoy:credential_cache` | Drops credential vault + hint files | Same as above | Used for red-team validation |
| `latency:snappy` | Disables chaff delays | Writes `/cowrie/runtime/latency.json` with low delay | Intended for benign-looking behavior |
| `latency:chaff` | Adds jitter and keystroke delays | Same file with higher delays | Helps evade fingerprinting |

### Extending the action space

1. Create a new profile in `infra/forwarder/forwarder.py`'s `ACTION_PROFILES`.
2. Re-run `scripts/generate_fake_logs.py` or live forwarder so it can consume the new action decision.
3. Update this document and rerun `controller/simulator.py --export-action-space`.

Each action is intentionally atomic so the contextual bandit (LinUCB/Thompson) can reason about per-session changes. For richer strategies (Week 9+), combine actions into macro profiles within the simulator, but keep the live action space limited to the table above for interpretability.




