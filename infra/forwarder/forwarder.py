#!/usr/bin/env python3
import os
import time
import json
import math
import statistics
import traceback
from pathlib import Path
from collections import defaultdict, Counter
from pymongo import MongoClient
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from dateutil import parser as dateparser
import requests
from bson import json_util

# ----- Config -----
CONTROLLER_URL = os.getenv("CONTROLLER_URL", "http://host.docker.internal:9000")
# MONGO selection helper will try env, then localhost, then docker hostname 'mongo'
_MONGO_ENV = os.getenv("MONGO_URI", None)

def _pick_mongo_uri():
    candidates = []
    if _MONGO_ENV:
        candidates.append(_MONGO_ENV)
    candidates += ["mongodb://localhost:27017", "mongodb://mongo:27017"]
    for uri in candidates:
        try:
            c = MongoClient(uri, serverSelectionTimeoutMS=2000)
            c.server_info()
            print("Using Mongo URI:", uri)
            return uri
        except Exception:
            continue
    return candidates[0] if candidates else "mongodb://localhost:27017"

MONGO_URI = _pick_mongo_uri()
LOG_DIR = os.getenv("LOG_DIR", "/cowrie/log")   # where Cowrie writes json logs
# ------------------

# Runtime / action orchestration paths
REPO_ROOT = Path(os.getenv("REPO_ROOT", Path(__file__).resolve().parents[2]))
RUNTIME_ROOT = Path(os.getenv("HONEYPOT_RUNTIME_ROOT", REPO_ROOT / "honeypot" / "runtime"))
BANNER_FILE = RUNTIME_ROOT / "banner.txt"
SERVICES_FILE = RUNTIME_ROOT / "services.json"
FINGERPRINT_FILE = RUNTIME_ROOT / "fingerprint.json"
LATENCY_FILE = RUNTIME_ROOT / "latency.json"
PROFILE_FILE = RUNTIME_ROOT / "applied_profile.json"
DECOY_ROOT = Path(os.getenv("HONEYPOT_DECOY_DIR", RUNTIME_ROOT / "decoys"))
DECISION_LOG_PATH = Path(os.getenv("DECISIONS_LOG_PATH", REPO_ROOT / "logs" / "controller_decisions.log"))

ACTION_PROFILES = {
    "banner:generic": {
        "banner": "Authorized access only. Device: NX-5410 Embedded Controller",
        "fingerprint": {"os": "EmbeddedLinux", "kernel": "3.10.14"},
        "latency": {"mode": "snappy", "keystroke_delay": 0.04}
    },
    "banner:os_hint": {
        "banner": "Welcome to Acme Finance Gateway (Ubuntu 22.04 LTS)",
        "fingerprint": {"os": "Ubuntu", "kernel": "5.15.0"},
        "latency": {"mode": "snappy", "keystroke_delay": 0.02}
    },
    "service:ftp_on": {
        "services": {"ftp": True}
    },
    "service:ftp_off": {
        "services": {"ftp": False}
    },
    "service:http_echo": {
        "services": {"http_echo": True}
    },
    "fingerprint:linux": {
        "fingerprint": {"os": "Ubuntu", "kernel": "5.4.0"}
    },
    "fingerprint:windows": {
        "fingerprint": {"os": "Windows_Server", "build": "17763"}
    },
    "filesystem:noisy_logs": {
        "decoy_files": [
            {
                "path": "var/log/auth.log",
                "content": "[sudo] password for svcbackup: *****\nFailed password for admin from 10.2.4.8 port 51822 ssh2",
                "overwrite": True
            },
            {
                "path": "var/spool/cron/crontabs/root",
                "content": "*/15 * * * * /usr/local/bin/backup.sh\n",
                "overwrite": False
            }
        ]
    },
    "decoy:finance_drop": {
        "decoy_files": [
            {
                "path": "home/admin/docs/Q4-Projections.xlsx.txt",
                "content": "CONFIDENTIAL: Revenue forecast for Q4.\nDo not share outside Finance.\n",
                "overwrite": True
            }
        ]
    },
    "decoy:credential_cache": {
        "decoy_files": [
            {
                "path": "home/admin/.vault/creds.json",
                "content": json.dumps({"vpn": "vpn.acme.local", "user": "backup_svc", "otp_seed": "A1B2C3D4"}, indent=2),
                "overwrite": True
            },
            {
                "path": "home/admin/.vault/README.txt",
                "content": "Rotate secrets weekly. Last rotation: 2025-10-31.\n",
                "overwrite": True
            }
        ]
    },
    "latency:snappy": {
        "latency": {"mode": "snappy", "keystroke_delay": 0.01, "jitter": 0.0}
    },
    "latency:chaff": {
        "latency": {"mode": "chaff", "keystroke_delay": 0.2, "jitter": 0.15}
    }
}

CURRENT_PROFILE_STATE = {
    "banner": None,
    "services": {"ftp": False, "http_echo": False},
    "fingerprint": {"os": "Ubuntu", "kernel": "5.15.0"},
    "latency": {"mode": "snappy", "keystroke_delay": 0.05, "jitter": 0.01}
}

def _ensure_runtime_dirs():
    for path in [RUNTIME_ROOT, DECOY_ROOT, DECISION_LOG_PATH.parent]:
        path.mkdir(parents=True, exist_ok=True)

_ensure_runtime_dirs()

def log_controller_event(kind, payload):
    entry = {"ts": time.time(), "kind": kind}
    entry.update(payload)
    try:
        with open(DECISION_LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, default=str) + "\n")
    except Exception as exc:
        print("Failed to write controller log:", exc)

def _write_text(path: Path, content: str, overwrite: bool = True):
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        if not overwrite and path.exists():
            return
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
    except Exception as exc:
        print(f"Failed writing {path}: {exc}")

def _write_json(path: Path, payload: dict):
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, default=str)
    except Exception as exc:
        print(f"Failed writing json {path}: {exc}")

def _apply_decoy_files(defs):
    for spec in defs:
        target = (DECOY_ROOT / spec["path"]).resolve()
        # ensure target sits under DECOY_ROOT
        if DECOY_ROOT not in target.parents:
            continue
        _write_text(target, spec.get("content", ""), spec.get("overwrite", True))

def apply_action_to_honeypot(action: str, session_id: str):
    profile = ACTION_PROFILES.get(action)
    if not profile:
        return
    # merge state
    for key, value in profile.items():
        if key == "decoy_files":
            _apply_decoy_files(value)
            continue
        if isinstance(value, dict):
            merged = CURRENT_PROFILE_STATE.get(key, {}).copy()
            merged.update(value)
            CURRENT_PROFILE_STATE[key] = merged
        else:
            CURRENT_PROFILE_STATE[key] = value
    # persist primary artifacts
    if CURRENT_PROFILE_STATE.get("banner"):
        _write_text(BANNER_FILE, CURRENT_PROFILE_STATE["banner"])
    if CURRENT_PROFILE_STATE.get("services"):
        _write_json(SERVICES_FILE, CURRENT_PROFILE_STATE["services"])
    if CURRENT_PROFILE_STATE.get("fingerprint"):
        _write_json(FINGERPRINT_FILE, CURRENT_PROFILE_STATE["fingerprint"])
    if CURRENT_PROFILE_STATE.get("latency"):
        _write_json(LATENCY_FILE, CURRENT_PROFILE_STATE["latency"])
    profile_payload = {
        "session_id": session_id,
        "action": action,
        "ts": time.time(),
        "profile": profile
    }
    _write_json(PROFILE_FILE, profile_payload)
    log_controller_event("apply", profile_payload)


# Mongo client + collections
client = MongoClient(MONGO_URI)
db = client['honeypot']
raw_collection = db['sessions']
agg_collection = db['sessions_agg']

# in-memory session aggregator
sessions = defaultdict(lambda: {
    "first_ts": None,
    "last_ts": None,
    "cmds": [],
    "cmd_ts": [],
    "recent_cmds": [],
    "downloads": 0,
    "unique_cmds": set(),
    "src_ip": None,
    "action": None,
    "action_id": None
})

# ----- Controller helpers -----
def send_to_controller(session_id, context):
    try:
        resp = requests.post(
            f"{CONTROLLER_URL}/decide",
            json={"session_id": session_id, "context": context},
            timeout=5
        )
        return resp.json()
    except Exception as e:
        print("Controller error (decide):", e)
        return {"action": "default", "action_id": session_id}

def send_reward_to_controller(action_id, session_id, reward):
    payload = {"action_id": action_id, "session_id": session_id, "reward": float(reward)}
    try:
        requests.post(
            f"{CONTROLLER_URL}/report",
            json=payload,
            timeout=5
        )
        print(f"[controller] reported reward={reward} for session={session_id}")
    except Exception as e:
        print("Controller error (report):", e)
    finally:
        log_controller_event("reward", payload)

# ----- Features & Reward -----
def _cmd_entropy(commands):
    if not commands:
        return 0.0
    tokens = [str(c).split()[0] if isinstance(c, str) else str(c) for c in commands]
    counts = Counter(tokens)
    total = sum(counts.values())
    if total == 0:
        return 0.0
    ent = 0.0
    for c in counts.values():
        p = c / total
        ent -= p * math.log(p + 1e-9, 2)
    max_ent = math.log(len(counts) + 1e-9, 2)
    if max_ent <= 0:
        return 0.0
    return min(1.0, ent / max_ent)

def _burstiness(ts_list):
    if not ts_list or len(ts_list) < 3:
        return 0.0
    ordered = sorted(ts_list)
    gaps = [ordered[i+1] - ordered[i] for i in range(len(ordered) - 1)]
    if len(gaps) < 2:
        return 0.0
    mean_gap = statistics.mean(gaps)
    stdev_gap = statistics.stdev(gaps)
    denom = stdev_gap + mean_gap
    if denom == 0:
        return 0.0
    burst = (stdev_gap - mean_gap) / denom
    return max(-1.0, min(1.0, burst))

def compute_features(session):
    first = session["first_ts"]
    last = session["last_ts"]
    duration = 0.0
    if first and last:
        duration = (last - first).total_seconds()
    cmd_count = len(session["cmds"])
    unique_cmds = len(session["unique_cmds"])
    downloads = session["downloads"]
    cmd_rate = cmd_count / max(duration, 1.0) if duration > 0 else float(cmd_count)
    entropy = _cmd_entropy(session["cmds"])
    burstiness = _burstiness(session["cmd_ts"])
    recent_unique_ratio = 0.0
    if session["recent_cmds"]:
        recent_unique_ratio = len(set(session["recent_cmds"])) / len(session["recent_cmds"])
    return {
        "duration": duration,
        "cmd_count": cmd_count,
        "unique_cmds": unique_cmds,
        "downloads": downloads,
        "reward": 0.0,
        "cmd_rate": cmd_rate,
        "cmd_entropy": entropy,
        "burstiness": burstiness,
        "recent_unique_ratio": recent_unique_ratio,
        "dummy1": 0.0,
        "dummy2": 0.0,
        "dummy3": 0.0
    }

def compute_reward(session):
    first = session["first_ts"]
    last = session["last_ts"]
    duration = 0.0
    if first and last:
        duration = max(0.0, (last - first).total_seconds())
    unique_cmds = len(session["unique_cmds"])
    downloads = session["downloads"]
    entropy = _cmd_entropy(session["cmds"])
    dur_norm = min(duration / 300.0, 1.0)
    cmd_norm = min(unique_cmds / 6.0, 1.0)
    download_norm = min(downloads / 2.0, 1.0)
    reward = 0.45 * dur_norm + 0.25 * cmd_norm + 0.2 * download_norm + 0.1 * entropy
    return max(0.0, min(reward, 1.0))

# ----- Event processing -----
def safe_parse_timestamp(ts):
    try:
        return dateparser.parse(ts)
    except Exception:
        return None

def process_event_obj(obj):
    # store raw event safely (avoid storing unserializable types as-is)
    try:
        if "timestamp" in obj:
            try:
                obj["_ts_parsed"] = dateparser.parse(obj["timestamp"]).isoformat()
            except Exception:
                obj["_ts_parsed"] = obj["timestamp"]
        raw_collection.insert_one(obj)
    except Exception as e:
        print("Mongo insert raw failed:", e)

    # determine session id
    session_id = None
    if "session" in obj:
        session_id = obj.get("session")
    elif "sessionid" in obj:
        session_id = obj.get("sessionid")
    else:
        src = obj.get("src_ip") or obj.get("src_ip_str") or obj.get("src_ip_addr") or "unknown"
        ts = obj.get("timestamp", str(time.time()))
        session_id = f"{src}-{ts}"

    sess = sessions[session_id]

    # timestamps
    parsed = None
    if "timestamp" in obj:
        try:
            parsed = dateparser.parse(obj["timestamp"])
        except Exception:
            parsed = None
    if parsed:
        if sess["first_ts"] is None or parsed < sess["first_ts"]:
            sess["first_ts"] = parsed
        if sess["last_ts"] is None or parsed > sess["last_ts"]:
            sess["last_ts"] = parsed

    # src ip
    if not sess["src_ip"]:
        sess["src_ip"] = obj.get("src_ip") or obj.get("src_ip_str") or obj.get("src_ip_addr")

    # commands
    if "command" in obj or "input" in obj:
        cmd = obj.get("command") or obj.get("input") or obj.get("message")
        if cmd:
            sess["cmds"].append(cmd)
            sess["unique_cmds"].add(cmd.split()[0] if isinstance(cmd, str) else cmd)
            sess["recent_cmds"].append(cmd.split()[0] if isinstance(cmd, str) else str(cmd))
            if len(sess["recent_cmds"]) > 12:
                sess["recent_cmds"].pop(0)
            event_ts = parsed.timestamp() if parsed else time.time()
            sess["cmd_ts"].append(event_ts)

    # downloads detection (safe dump)
    try:
        s = json_util.dumps(obj).lower()
    except Exception:
        obj_clean = dict(obj)
        obj_clean.pop("_id", None)
        s = json.dumps(obj_clean, default=str).lower()
    if "wget" in s or "curl" in s or "download" in str(obj.get("eventid","")).lower():
        sess["downloads"] += 1

    # session closed?
    eventid = obj.get("eventid") or obj.get("event") or ""
    if "session.closed" in str(eventid) or "cowrie.session.closed" in str(eventid):
        finish_session(session_id, sess)
    else:
        # call controller once at first meaningful event if no action yet
        if sess["action_id"] is None:
            ctx = compute_features(sess)
            decision = send_to_controller(session_id, ctx)
            sess["action"] = decision.get("action")
            sess["action_id"] = decision.get("action_id")
            print(f"[controller decide] session={session_id} action={sess['action']} id={sess['action_id']}")
            log_controller_event("decision", {"session_id": session_id, "action": sess["action"], "context": ctx})
            apply_action_to_honeypot(sess["action"], session_id)

def finish_session(session_id, session_data):
    try:
        features = compute_features(session_data)
        reward = compute_reward(session_data)
        features["reward"] = reward

        agg_doc = {
            "session_id": session_id,
            "src_ip": session_data.get("src_ip"),
            "start": session_data.get("first_ts").isoformat() if session_data.get("first_ts") else None,
            "end": session_data.get("last_ts").isoformat() if session_data.get("last_ts") else None,
            "duration": features["duration"],
            "cmd_count": features["cmd_count"],
            "unique_cmds": features["unique_cmds"],
            "downloads": features["downloads"],
            "reward": reward,
            "applied_action": session_data.get("action"),
            "applied_action_id": session_data.get("action_id"),
            "ts": time.time()
        }

        try:
            agg_collection.insert_one(agg_doc)
        except Exception as e:
            print("Failed to insert aggregated doc:", e)

        action_id = session_data.get("action_id") or session_id
        send_reward_to_controller(action_id, session_id, reward)
        print(f"[session finished] {session_id} reward={reward} saved.")
    except Exception:
        print("Error in finish_session:", traceback.format_exc())
    finally:
        if session_id in sessions:
            del sessions[session_id]

# ----- File reading / watchdog -----
def process_file(path):
    try:
        with open(path, 'r', errors='ignore') as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                obj = None
                try:
                    obj = json.loads(line)
                except Exception:
                    try:
                        start = line.index('{')
                        obj = json.loads(line[start:])
                    except Exception:
                        continue
                if obj:
                    process_event_obj(obj)
    except Exception:
        print("Error processing file:", path, traceback.format_exc())

class NewFileHandler(FileSystemEventHandler):
    def on_created(self, event):
        if event.is_directory:
            return
        path = event.src_path
        if path.endswith(".log") or path.endswith(".json"):
            try:
                process_file(path)
            except Exception as e:
                print("error processing created file", path, e)

def initial_scan():
    try:
        for fname in os.listdir(LOG_DIR):
            full = os.path.join(LOG_DIR, fname)
            if os.path.isfile(full):
                process_file(full)
    except Exception as e:
        print("initial_scan error", e)

# ----- Main -----
if __name__ == "__main__":
    print("Starting forwarder. LOG_DIR =", LOG_DIR, "MONGO_URI =", MONGO_URI, "CONTROLLER_URL =", CONTROLLER_URL)
    time.sleep(3)
    initial_scan()
    event_handler = NewFileHandler()
    observer = Observer()
    observer.schedule(event_handler, LOG_DIR, recursive=False)
    observer.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
    observer.join()
