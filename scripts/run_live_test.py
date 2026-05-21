#!/usr/bin/env python3
"""
Utility to orchestrate controlled live tests (Week 7 deliverable).
Generates lightweight sessions by pulling contexts from CSV or simulator logs
and records controller decisions/rewards into a JSONL report.
"""
import argparse
import json
import os
import random
import time
from datetime import datetime
from pathlib import Path

import pandas as pd
import requests

SCHEMA_PATH = os.environ.get("SCHEMA_PATH", "controller/feature_schema.json")
API_DECIDE = os.environ.get("API_DECIDE", "http://localhost:9000/decide")
API_REPORT = os.environ.get("API_REPORT", "http://localhost:9000/report")

with open(SCHEMA_PATH, "r", encoding="utf-8") as fh:
    FEATURE_ORDER = json.load(fh).get("features_order", [])


def load_source(csv_path: str | None, simulator_log: str | None):
    if simulator_log:
        rows = []
        with open(simulator_log, "r", encoding="utf-8") as fh:
            for line in fh:
                rows.append(json.loads(line))
        df = pd.DataFrame(rows)
        ctx = pd.json_normalize(df["context"])
        ctx["session_id"] = df["episode"].apply(lambda e: f"sim-{e}")
        ctx["reward"] = df["reward"]
        return ctx
    if not csv_path:
        raise SystemExit("provide --csv or --sim-log")
    return pd.read_csv(csv_path)


def context_from_row(row):
    return {feat: float(row.get(feat, 0.0)) for feat in FEATURE_ORDER}


def run_test(df: pd.DataFrame, sessions: int, sleep: float, out_file: Path):
    out_file.parent.mkdir(parents=True, exist_ok=True)
    with open(out_file, "w", encoding="utf-8") as fh:
        sample = df.sample(min(len(df), sessions))
        for idx, (_, row) in enumerate(sample.iterrows(), start=1):
            session_id = row.get("session_id") or f"live-{int(time.time())}-{idx}"
            context = context_from_row(row)
            response = requests.post(API_DECIDE, json={"session_id": session_id, "context": context}, timeout=10)
            if response.status_code != 200:
                print("decide failed:", response.status_code, response.text)
                continue
            decision = response.json()
            reward = float(row.get("reward", random.random()))
            report_payload = {
                "action_id": decision["action_id"],
                "session_id": session_id,
                "reward": reward,
                "metadata": {"source": "live_test"}
            }
            requests.post(API_REPORT, json=report_payload, timeout=10)
            record = {
                "ts": datetime.utcnow().isoformat(),
                "session_id": session_id,
                "action": decision["action"],
                "reward": reward,
                "context": context
            }
            fh.write(json.dumps(record) + "\n")
            time.sleep(sleep)
    print(f"Wrote test log to {out_file}")


def parse_args():
    parser = argparse.ArgumentParser(description="Run controlled live test sessions.")
    parser.add_argument("--csv", default="notebooks/features_agg.csv")
    parser.add_argument("--sim-log", help="Use simulator log instead of CSV.")
    parser.add_argument("--sessions", type=int, default=50)
    parser.add_argument("--sleep", type=float, default=0.5)
    parser.add_argument("--out", default="reports/week7_live_test_log.jsonl")
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    df = load_source(args.csv, args.sim_log)
    run_test(df, args.sessions, args.sleep, Path(args.out))



