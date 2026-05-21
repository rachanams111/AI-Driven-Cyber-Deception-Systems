#!/usr/bin/env python3
"""
Week 10 robustness tests: fingerprint similarity + controller adaptation logs.
"""
import argparse
import json
import os
import shutil
import subprocess
from pathlib import Path

import numpy as np

RUNTIME_ROOT = Path(os.environ.get("HONEYPOT_RUNTIME_ROOT", Path(__file__).resolve().parents[1] / "honeypot" / "runtime"))
FINGERPRINT_FILE = RUNTIME_ROOT / "fingerprint.json"
PROFILE_FILE = RUNTIME_ROOT / "applied_profile.json"
REPORT_DIR = Path("reports")


def cosine_similarity(vec_a, vec_b):
    a = np.array(vec_a, dtype=float)
    b = np.array(vec_b, dtype=float)
    if np.linalg.norm(a) == 0 or np.linalg.norm(b) == 0:
        return 0.0
    return float(a.dot(b) / (np.linalg.norm(a) * np.linalg.norm(b)))


def run_nmap_scan(target: str, ports: str):
    nmap = shutil.which("nmap")
    if not nmap:
        return {"available": False, "reason": "nmap binary not found"}
    cmd = [nmap, "-O", target]
    if ports:
        cmd.extend(["-p", ports])
    try:
        output = subprocess.check_output(cmd, stderr=subprocess.STDOUT, text=True, timeout=90)
        return {"available": True, "output": output}
    except subprocess.CalledProcessError as exc:
        return {"available": True, "error": exc.output}
    except subprocess.TimeoutExpired:
        return {"available": True, "error": "nmap timeout"}


def parse_nmap_guess(output: str):
    guess = None
    for line in output.splitlines():
        if line.startswith("OS details") or line.startswith("Running"):
            guess = line.split(":", 1)[-1].strip()
            break
    return guess or "unknown"


def load_fingerprint():
    if not FINGERPRINT_FILE.exists():
        return {}
    with open(FINGERPRINT_FILE, "r", encoding="utf-8") as fh:
        return json.load(fh)


def fingerprint_vector(fp: dict):
    os_map = {"Ubuntu": [1, 0, 0], "Windows_Server": [0, 1, 0], "EmbeddedLinux": [0, 0, 1]}
    os_vec = os_map.get(fp.get("os"), [0, 0, 0])
    kernel = fp.get("kernel") or fp.get("build") or ""
    kernel_val = sum(ord(c) for c in str(kernel)) % 1000 / 1000.0
    return os_vec + [kernel_val]


def write_report(payload: dict, out_path: Path):
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)
    print(f"Wrote report to {out_path}")


def main():
    parser = argparse.ArgumentParser(description="Run robustness + fingerprint tests.")
    parser.add_argument("--nmap-target", default="127.0.0.1", help="Host to scan (use SSH port).")
    parser.add_argument("--ports", default="2222", help="Port list for nmap.")
    parser.add_argument("--out", default="reports/week10_fingerprint_report.json")
    args = parser.parse_args()

    fp = load_fingerprint()
    nmap_result = run_nmap_scan(args.nmap_target, args.ports)
    similarity = None
    guess = None

    if nmap_result.get("available") and nmap_result.get("output"):
        guess = parse_nmap_guess(nmap_result["output"])
        fp_vec = fingerprint_vector(fp)
        guess_vec = fingerprint_vector({"os": "Ubuntu" if "Linux" in guess else "Windows_Server", "kernel": guess})
        similarity = cosine_similarity(fp_vec, guess_vec)

    profile_meta = {}
    if PROFILE_FILE.exists():
        with open(PROFILE_FILE, "r", encoding="utf-8") as fh:
            profile_meta = json.load(fh)

    report = {
        "fingerprint": fp,
        "profile": profile_meta,
        "nmap": nmap_result,
        "nmap_guess": guess,
        "similarity": similarity
    }
    write_report(report, Path(args.out))


if __name__ == "__main__":
    main()



