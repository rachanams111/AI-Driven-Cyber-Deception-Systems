#!/usr/bin/env python3
"""
Week 10 adversarial test harness.
Simulates an attacker that adapts based on previous controller actions.
"""
import argparse
import json
import os
import random
import time
from pathlib import Path

import numpy as np
import requests

SCHEMA_PATH = os.environ.get("SCHEMA_PATH", "controller/feature_schema.json")
API_DECIDE = os.environ.get("API_DECIDE", "http://localhost:9000/decide")
API_REPORT = os.environ.get("API_REPORT", "http://localhost:9000/report")

with open(SCHEMA_PATH, "r", encoding="utf-8") as fh:
    FEATURE_ORDER = json.load(fh).get("features_order", [])

ADVERSARY_MODES = ["scan", "linger", "download"]


def sample_context(mode, counter):
    base = {
        "duration": np.random.gamma(shape=2, scale=30),
        "cmd_count": np.random.poisson(6),
        "unique_cmds": np.random.poisson(4),
        "downloads": max(0, np.random.normal(0.3, 0.3)),
        "reward": 0.4,
        "cmd_rate": np.random.uniform(0.5, 4),
        "cmd_entropy": np.random.uniform(0.2, 0.9),
        "burstiness": np.random.uniform(-0.2, 0.5),
        "recent_unique_ratio": np.random.uniform(0.3, 0.9),
        "dummy1": 0.0,
        "dummy2": 0.0,
        "dummy3": 0.0
    }
    if mode == "scan":
        base["duration"] = np.random.uniform(5, 60)
        base["cmd_count"] = np.random.randint(1, 4)
        base["cmd_rate"] = np.random.uniform(4, 8)
        base["cmd_entropy"] = np.random.uniform(0.1, 0.3)
    elif mode == "download":
        base["downloads"] = np.random.uniform(1, 3)
        base["duration"] = np.random.uniform(60, 240)
    elif mode == "linger":
        base["duration"] = np.random.uniform(120, 360)
        base["cmd_entropy"] = np.random.uniform(0.5, 1.0)
    base["reward"] = 0.35 + 0.05 * counter
    return {k: float(base.get(k, 0.0)) for k in FEATURE_ORDER}


def adaptive_mode(prev_action, prev_reward):
    if prev_reward > 0.6:
        return "download"
    if prev_action and prev_action.startswith("latency:"):
        return "scan"
    if prev_action and "decoy" in prev_action:
        return "linger"
    return random.choice(ADVERSARY_MODES)


def run_adversary(episodes, wait, out_path: Path):
    out_path.parent.mkdir(parents=True, exist_ok=True)
    prev_action = None
    prev_reward = 0.0
    cumulative_reward = 0.0
    with open(out_path, "w", encoding="utf-8") as fh:
        for ep in range(1, episodes + 1):
            mode = adaptive_mode(prev_action, prev_reward)
            context = sample_context(mode, ep / episodes)
            session_id = f"adv-{int(time.time())}-{ep}"
            decide = requests.post(API_DECIDE, json={"session_id": session_id, "context": context}, timeout=10)
            if decide.status_code != 200:
                print("decide failed", decide.status_code, decide.text)
                continue
            decision = decide.json()
            reward = max(0.0, min(1.0, np.random.normal(0.5, 0.1)))
            if "decoy" in decision["action"]:
                reward -= 0.1  # decoys slow the adversary
            elif "latency:chaff" in decision["action"]:
                reward -= 0.05
            report_payload = {"action_id": decision["action_id"], "session_id": session_id, "reward": reward}
            requests.post(API_REPORT, json=report_payload, timeout=10)
            cumulative_reward += reward
            fh.write(json.dumps({
                "episode": ep,
                "mode": mode,
                "action": decision["action"],
                "reward": reward,
                "cumulative_reward": cumulative_reward
            }) + "\n")
            prev_action = decision["action"]
            prev_reward = reward
            time.sleep(wait)
    print(f"Adversarial log written to {out_path}")


def parse_args():
    parser = argparse.ArgumentParser(description="Adaptive red-team simulator.")
    parser.add_argument("--episodes", type=int, default=100)
    parser.add_argument("--wait", type=float, default=0.2)
    parser.add_argument("--out", default="reports/week10_adversarial_log.jsonl")
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    run_adversary(args.episodes, args.wait, Path(args.out))



