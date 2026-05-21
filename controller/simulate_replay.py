import argparse
import json
import os
import time
from pathlib import Path

import pandas as pd
import requests

API_DECIDE = os.environ.get("API_DECIDE", "http://localhost:9000/decide")
API_REPORT = os.environ.get("API_REPORT", "http://localhost:9000/report")
SCHEMA_PATH = os.environ.get("SCHEMA_PATH", "controller/feature_schema.json")

with open(SCHEMA_PATH, "r", encoding="utf-8") as fh:
    FEATURE_ORDER = json.load(fh).get("features_order", [])


def _load_dataframe(csv_path: Path):
    if not csv_path.exists():
        raise SystemExit(f"features file not found: {csv_path}")
    return pd.read_csv(csv_path)


def _load_from_simulator(log_path: Path):
    if not log_path.exists():
        raise SystemExit(f"simulator log not found: {log_path}")
    rows = []
    with open(log_path, "r", encoding="utf-8") as fh:
        for line in fh:
            rows.append(json.loads(line))
    df = pd.DataFrame(rows)
    df["session_id"] = df["episode"].apply(lambda e: f"sim-{e}")
    context_df = pd.json_normalize(df["context"])
    merged = pd.concat([df[["session_id"]], context_df], axis=1)
    merged["reward"] = df["reward"]
    return merged


def _context_from_row(row):
    return {feature: float(row.get(feature, 0.0)) for feature in FEATURE_ORDER}


def replay(df, limit=None, sleep=0.01):
    for idx, row in df.head(limit).iterrows():
        session_id = str(row.get("session_id", f"s{idx}"))
        context = _context_from_row(row)
        resp = requests.post(API_DECIDE, json={"session_id": session_id, "context": context})
        if resp.status_code != 200:
            print("decide failed:", resp.status_code, resp.text)
            continue
        action_id = resp.json()["action_id"]
        reward = float(row.get("reward", 0.0))
        payload = {"action_id": action_id, "session_id": session_id, "reward": reward, "metadata": {"idx": int(idx)}}
        rr = requests.post(API_REPORT, json=payload)
        if rr.status_code != 200:
            print("report failed:", rr.status_code, rr.text)
        time.sleep(sleep)


def parse_args():
    parser = argparse.ArgumentParser(description="Replay contexts through the controller API.")
    parser.add_argument("--csv", default="notebooks/features_agg.csv", help="Path to feature CSV.")
    parser.add_argument("--simulator-log", help="Optional simulator JSONL file.")
    parser.add_argument("--limit", type=int, help="Limit number of sessions.")
    parser.add_argument("--sleep", type=float, default=0.01, help="Delay between sessions.")
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    if args.simulator_log:
        df = _load_from_simulator(Path(args.simulator_log))
    else:
        df = _load_dataframe(Path(args.csv))
    replay(df, limit=args.limit, sleep=args.sleep)
    print("Replay complete")

