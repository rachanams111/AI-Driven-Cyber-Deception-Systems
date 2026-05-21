#!/usr/bin/env python3
"""
Sanitize Cowrie / controller logs by hashing identifiers and stripping PII.
"""
import argparse
import hashlib
import json
import os
import secrets
from datetime import datetime
from pathlib import Path

import pandas as pd
from pymongo import MongoClient


def _hash(value: str, salt: str) -> str:
    if value is None:
        value = ""
    digest = hashlib.sha256((salt + value).encode("utf-8")).hexdigest()
    return digest[:16]


def anonymize_row(row: dict, salt: str) -> dict:
    new_row = dict(row)
    session_id = str(new_row.get("session_id", ""))
    src_ip = str(new_row.get("src_ip", "0.0.0.0"))
    new_row["session_hash"] = _hash(session_id, salt)
    new_row["src_ip_hash"] = _hash(src_ip, salt)
    new_row.pop("_id", None)
    new_row["src_ip"] = f"anon-{new_row['src_ip_hash'][:6]}"
    if "username" in new_row:
        new_row["username"] = new_row["username"][:2] + "***"
    if "password" in new_row:
        new_row["password"] = "***"
    new_row["anonymized_ts"] = datetime.utcnow().isoformat()
    return new_row


def anonymize_dataframe(df: pd.DataFrame, salt: str) -> pd.DataFrame:
    rows = [anonymize_row(rec, salt) for rec in df.to_dict(orient="records")]
    return pd.DataFrame(rows)


def fetch_from_mongo(uri: str, collection: str, query: dict | None = None):
    client = MongoClient(uri)
    db_name, coll_name = collection.split(".", 1) if "." in collection else ("honeypot", collection)
    col = client[db_name][coll_name]
    cursor = col.find(query or {}, {"_id": 0})
    return pd.DataFrame(list(cursor))


def save_output(df: pd.DataFrame, out_path: Path):
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if out_path.suffix in {".jsonl", ".json"}:
        with open(out_path, "w", encoding="utf-8") as fh:
            for record in df.to_dict(orient="records"):
                fh.write(json.dumps(record) + "\n")
    else:
        df.to_csv(out_path, index=False)


def parse_args():
    parser = argparse.ArgumentParser(description="Anonymize honeypot logs.")
    parser.add_argument("--csv", help="Path to sessions CSV file.")
    parser.add_argument("--mongo", help="Mongo URI (e.g., mongodb://localhost:27017).")
    parser.add_argument("--collection", default="honeypot.sessions_agg", help="Mongo collection to dump.")
    parser.add_argument("--out", default="reports/week7_live_log_sample.jsonl", help="Output file.")
    parser.add_argument("--salt", help="Salt for hashing (auto-generated if missing).")
    parser.add_argument("--limit", type=int, help="Limit number of rows.")
    parser.add_argument("--dry-run", action="store_true", help="Print summary instead of writing file.")
    return parser.parse_args()


def main():
    args = parse_args()
    if not args.csv and not args.mongo:
        raise SystemExit("Please supply --csv or --mongo")

    salt = args.salt or secrets.token_hex(16)
    if args.csv:
        df = pd.read_csv(args.csv)
    else:
        df = fetch_from_mongo(args.mongo, args.collection)

    if args.limit:
        df = df.head(args.limit)

    anon_df = anonymize_dataframe(df, salt)

    if args.dry_run:
        print("Salt:", salt)
        print(anon_df.head(5).to_markdown())
    else:
        save_output(anon_df, Path(args.out))
        print(f"Anonymized {len(anon_df)} rows to {args.out}")


if __name__ == "__main__":
    main()



