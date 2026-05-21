#!/usr/bin/env python3
"""
Offline simulator for contextual bandit policies.
"""
import argparse
import json
import os
import random
import statistics
import time
from collections import Counter
from datetime import datetime
from pathlib import Path

import numpy as np

from controller.bandit import build_policy

SCHEMA_PATH = os.environ.get("SCHEMA_PATH", "controller/feature_schema.json")
MODEL_PATH = os.environ.get("MODEL_PATH", "controller/linucb.pkl")
POLICY_TYPE = os.environ.get("POLICY_TYPE", "linucb")

with open(SCHEMA_PATH, "r", encoding="utf-8") as fh:
    FEATURE_ORDER = json.load(fh).get("features_order", [])

ACTIONS = [
    "banner:generic",
    "banner:os_hint",
    "service:ftp_on",
    "service:ftp_off",
    "service:http_echo",
    "fingerprint:linux",
    "fingerprint:windows",
    "filesystem:noisy_logs",
    "decoy:finance_drop",
    "decoy:credential_cache",
    "latency:snappy",
    "latency:chaff"
]

ARCHETYPES = [
    {
        "name": "scanner",
        "weight": 0.35,
        "base_reward": 0.25,
        "mean": {"duration": 25, "cmd_count": 3, "unique_cmds": 3, "downloads": 0.1, "cmd_rate": 4},
        "std": {"duration": 10, "cmd_count": 1, "unique_cmds": 1, "downloads": 0.05, "cmd_rate": 1},
    },
    {
        "name": "loiterer",
        "weight": 0.25,
        "base_reward": 0.55,
        "mean": {"duration": 180, "cmd_count": 12, "unique_cmds": 8, "downloads": 0.6, "cmd_rate": 1.5},
        "std": {"duration": 60, "cmd_count": 3, "unique_cmds": 2, "downloads": 0.2, "cmd_rate": 0.5},
    },
    {
        "name": "downloader",
        "weight": 0.2,
        "base_reward": 0.45,
        "mean": {"duration": 90, "cmd_count": 8, "unique_cmds": 6, "downloads": 1.4, "cmd_rate": 2.2},
        "std": {"duration": 30, "cmd_count": 2, "unique_cmds": 2, "downloads": 0.4, "cmd_rate": 0.5},
    },
    {
        "name": "credential_hunter",
        "weight": 0.2,
        "base_reward": 0.6,
        "mean": {"duration": 210, "cmd_count": 16, "unique_cmds": 9, "downloads": 0.7, "cmd_rate": 1.8},
        "std": {"duration": 50, "cmd_count": 4, "unique_cmds": 3, "downloads": 0.3, "cmd_rate": 0.8},
    },
]

ACTION_EFFECTS = {
    "decoy:finance_drop": {"loiterer": 0.12, "credential_hunter": 0.08, "bias": 0.02},
    "decoy:credential_cache": {"credential_hunter": 0.15, "bias": 0.04},
    "filesystem:noisy_logs": {"scanner": -0.05, "loiterer": 0.03},
    "latency:chaff": {"scanner": -0.08, "loiterer": 0.04, "bias": 0.01},
    "latency:snappy": {"scanner": 0.05, "downloader": 0.02},
    "banner:os_hint": {"loiterer": 0.02, "credential_hunter": 0.03},
    "service:ftp_on": {"downloader": 0.08},
    "service:http_echo": {"scanner": -0.02, "bias": 0.01},
    "fingerprint:windows": {"credential_hunter": 0.05, "downloader": 0.02},
    "fingerprint:linux": {"scanner": 0.01},
}


def _normalize(val, min_v, max_v):
    if max_v == min_v:
        return 0.0
    clipped = max(min_v, min(max_v, val))
    return (clipped - min_v) / (max_v - min_v)


def _sample_context(archetype):
    ctx = {}
    for feat in FEATURE_ORDER:
        mean = archetype["mean"].get(feat, 0.0)
        std = archetype["std"].get(feat, 0.15 * max(1.0, mean))
        if feat in {"recent_unique_ratio", "cmd_entropy", "burstiness"}:
            mean = archetype["mean"].get(feat, random.uniform(0.2, 0.8))
            std = archetype["std"].get(feat, 0.1)
        val = np.random.normal(mean, std)
        if feat in {"recent_unique_ratio", "cmd_entropy"}:
            val = max(0.0, min(1.0, val))
        elif feat == "burstiness":
            val = max(-1.0, min(1.0, val))
        else:
            val = max(0.0, float(val))
        ctx[feat] = float(val)
    ctx["reward"] = archetype.get("base_reward", 0.3)
    return ctx


def _to_vec(context):
    vec = np.array([float(context.get(k, 0.0)) for k in FEATURE_ORDER], dtype=float)
    norm = np.linalg.norm(vec)
    if norm > 0:
        vec = vec / (norm + 1e-9)
    return vec


def _reward_from_action(action, archetype_name, context):
    base = context.get("reward", 0.3)
    entropy = context.get("cmd_entropy", 0.0)
    downloads = _normalize(context.get("downloads", 0.0), 0, 3)
    burstiness = context.get("burstiness", 0.0) * 0.05
    bias = ACTION_EFFECTS.get(action, {}).get("bias", 0.0)
    archetype_bonus = ACTION_EFFECTS.get(action, {}).get(archetype_name, 0.0)
    reward = base + 0.1 * entropy + 0.15 * downloads + burstiness + bias + archetype_bonus
    noise = np.random.normal(0, 0.05)
    if random.random() < 0.05:
        noise += random.choice([-0.2, 0.2])
    reward = max(0.0, min(1.0, reward + noise))
    return reward


def _choose_archetype():
    weights = [a["weight"] for a in ARCHETYPES]
    choice = random.choices(ARCHETYPES, weights=weights, k=1)[0]
    return choice


def run_simulation(policy_name, episodes, alpha, beta, save_model=False):
    dim = max(len(FEATURE_ORDER), 1)
    init_kwargs = {"linucb": {"alpha": alpha}, "thompson": {"beta": beta}}
    policy = build_policy(policy_name, ACTIONS, dim, **init_kwargs.get(policy_name, {}))
    run_dir = Path("reports/simulator_runs")
    run_dir.mkdir(parents=True, exist_ok=True)
    run_path = run_dir / f"{datetime.utcnow().strftime('%Y%m%dT%H%M%S')}_{policy_name}.jsonl"
    totals = []
    action_counter = Counter()
    regret_proxy = []

    with open(run_path, "w", encoding="utf-8") as fh:
        for episode in range(1, episodes + 1):
            archetype = _choose_archetype()
            context = _sample_context(archetype)
            vec = _to_vec(context)
            action, scores = policy.decide(vec)
            reward = _reward_from_action(action, archetype["name"], context)
            policy.update(action, vec, reward)
            totals.append(reward)
            action_counter[action] += 1
            theoretical_best = max(
                (_reward_from_action(a, archetype["name"], context) for a in ACTIONS), default=reward
            )
            regret_proxy.append(theoretical_best - reward)
            record = {
                "episode": episode,
                "archetype": archetype["name"],
                "context": context,
                "action": action,
                "reward": reward,
                "scores": scores
            }
            fh.write(json.dumps(record) + "\n")

    avg_reward = statistics.mean(totals) if totals else 0.0
    regret = statistics.mean(regret_proxy) if regret_proxy else 0.0
    print(f"[simulator] episodes={episodes} policy={policy_name} avg_reward={avg_reward:.3f} regret~{regret:.3f}")
    print("Action distribution:")
    for action, count in action_counter.most_common():
        print(f"  {action:<25} {count:>6} ({count / episodes:.2%})")

    if save_model:
        Path(MODEL_PATH).parent.mkdir(parents=True, exist_ok=True)
        policy.save(MODEL_PATH)
        print(f"Saved policy snapshot to {MODEL_PATH}")

    return run_path


def parse_args():
    parser = argparse.ArgumentParser(description="Offline simulator for the honeypot controller.")
    parser.add_argument("--episodes", type=int, default=2000, help="Number of simulated sessions.")
    parser.add_argument("--policy", default=POLICY_TYPE, choices=["linucb", "thompson"], help="Policy type.")
    parser.add_argument("--alpha", type=float, default=float(os.getenv("LINUCB_ALPHA", 0.8)))
    parser.add_argument("--beta", type=float, default=float(os.getenv("THOMPSON_BETA", 0.5)))
    parser.add_argument("--save-model", action="store_true", help="Persist the trained policy to disk.")
    parser.add_argument("--list-actions", action="store_true", help="Print the action space and exit.")
    return parser.parse_args()


def main():
    args = parse_args()
    if args.list_actions:
        print("Available actions:")
        for action in ACTIONS:
            print(" -", action)
        return
    run_path = run_simulation(args.policy, args.episodes, args.alpha, args.beta, save_model=args.save_model)
    print(f"Simulation log written to {run_path}")


if __name__ == "__main__":
    main()

