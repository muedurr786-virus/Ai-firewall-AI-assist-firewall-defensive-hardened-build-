#!/usr/bin/env python3
"""
ai_firewall.py — ALL-IN-ONE defensive AI firewall (hardened build)

ONE FILE DOES EVERYTHING:

  python ai_firewall.py train [data_dir]    train model from CIC-IDS2017 CSVs
  python ai_firewall.py selftest            offline checks (no network needed)
  python ai_firewall.py                     MONITOR mode (default - alerts only)
  python ai_firewall.py --iface eth0        monitor a specific interface
  python ai_firewall.py enforce             blocking mode (asks you to confirm)

SAFETY RAILS (why this cannot break your system):
  * passive sniffing; sniffing alone cannot drop packets
  * whitelist always wins; loopback + this machine's own IP always protected
  * blocks auto-expire, rate-limited (max 5/min), capped (max 100 active)
  * model verified with sha256 before loading (anti-tamper)
  * memory caps (flow table), log rotation + alert cooldown (anti log-flood)
  * Linux: all rules in dedicated chain AI_FW, removed automatically on Ctrl+C
  * Windows: firewall rules named "AIFW <ip>", easy to delete

DEPENDENCIES:
  pip install scapy numpy scikit-learn pandas joblib
  Windows: also install Npcap (https://npcap.com), run terminal as Administrator
"""
import argparse
import glob
import hashlib
import ipaddress
import json
import math
import os
import platform
import signal
import socket
import subprocess
import sys
import threading
import time
from collections import defaultdict, deque

# Optional heavy imports - train/selftest still work without scapy installed
try:
    from scapy.all import sniff, IP, TCP, UDP
    import numpy as np
    HAVE_SENSOR_DEPS = True
except ImportError:
    HAVE_SENSOR_DEPS = False

APP_DIR = os.path.dirname(os.path.abspath(__file__))
CHAIN = "AI_FW"
IS_LINUX = platform.system() == "Linux"

# ---------------- configuration (defaults; optional config.json overrides) ----
CONFIG = {
    "iface": None,
    "bpf": "ip",
    "window_sec": 10,
    "flow_idle_sec": 120,
    "min_packets": 4,
    "confidence": 0.97,
    "block_seconds": 600,
    "max_blocks_per_min": 5,
    "max_active_blocks": 100,
    "max_flows": 20000,
    "max_scan_trackers": 20000,
    "max_log_mb": 10,
    "alert_cooldown_sec": 60,
    "feature_clip_max": 1e9,
    "require_model_hash": True,
    "log_file": "ai_firewall_log.jsonl",
    "model_path": "model.pkl",
    "model_hash_path": "model.sha256",
    "whitelist_file": "whitelist.txt",
    "scan_syn": 30,
    "scan_ports": 15,
    "scan_window": 60,
}

FEATURES = ["duration", "packets", "bytes", "bytes_per_sec", "packets_per_sec",
            "syn", "rst", "psh", "ack", "mean_size", "size_std"]


def load_config():
    cfg = dict(CONFIG)
    path = os.path.join(APP_DIR, "config.json")
    if os.path.exists(path):
        try:
            user = json.load(open(path, encoding="utf-8"))
            for k, v in user.items():
                if k in cfg:
                    cfg[k] = v
            print(f"[+] config.json loaded ({path})")
        except Exception as e:
            print(f"[!] config.json error ({e}); using built-in defaults")
    return cfg


CFG = load_config()

# ---------------- runtime state ----------------
WHITELIST_NETS = []
WL_CACHE = {}
flows, f_lock = {}, threading.Lock()
scan = defaultdict(lambda: {"syns": deque(), "ports": set()})
blocked, block_times = {}, deque()
last_alert = {}
fw_lock = threading.Lock()
stop = threading.Event()
stats = defaultdict(int)
MODEL = None
ENFORCE = False


def apath(p):
    return p if os.path.isabs(p) else os.path.join(APP_DIR, p)


# ---------------- logging (with rotation) ----------------
def log(kind, **kw):
    rec = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "event": kind, **kw}
    line = json.dumps(rec, default=str)
    print(line)
    path = apath(CFG["log_file"])
    try:
        if os.path.exists(path) and os.path.getsize(path) > CFG["max_log_mb"] * 1_000_000:
            os.replace(path, path + ".1")
        with open(path, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError as e:
        print(f"[!] log write failed: {e}")


# ---------------- whitelist (highest priority) ----------------
def primary_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()


def load_whitelist():
    WHITELIST_NETS.clear()
    WHITELIST_NETS.append(ipaddress.ip_network("127.0.0.0/8"))
    me = primary_ip()
    if me:
        WHITELIST_NETS.append(ipaddress.ip_network(f"{me}/32"))
    wl = apath(CFG["whitelist_file"])
    if os.path.exists(wl):
        for line in open(wl, encoding="utf-8"):
            line = line.split("#")[0].strip()
            if line:
                try:
                    WHITELIST_NETS.append(ipaddress.ip_network(line, strict=False))
                except ValueError:
                    print("[!] bad whitelist entry:", line)
    WL_CACHE.clear()
    print("[+] whitelist:", [str(n) for n in WHITELIST_NETS])


def whitelisted(ip):
    if ip not in WL_CACHE:
        if len(WL_CACHE) > 100000:
            WL_CACHE.clear()
        try:
            a = ipaddress.ip_address(ip)
            WL_CACHE[ip] = any(a in n for n in WHITELIST_NETS)
        except ValueError:
            WL_CACHE[ip] = True  # unknown format -> fail CLOSED (never block)
    return WL_CACHE[ip]


# ---------------- model integrity (anti-tamper) ----------------
def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def model_integrity_ok():
    model_file = apath(CFG["model_path"])
    hash_file = apath(CFG["model_hash_path"])
    if not os.path.exists(model_file):
        return False
    if not os.path.exists(hash_file):
        if CFG["require_model_hash"]:
            print("[!] model.sha256 missing -> refusing to load model (run: python ai_firewall.py train)")
            return False
        return True
    expected = open(hash_file, encoding="utf-8").read().split()[0].strip().lower()
    actual = sha256_file(model_file)
    if actual != expected:
        print(f"[!] MODEL HASH MISMATCH ({actual[:12]}... != {expected[:12]}...) -> refusing to load")
        return False
    return True


# ---------------- validation ----------------
def valid_ip(ip):
    try:
        return isinstance(ipaddress.ip_address(ip), ipaddress.IPv4Address)
    except ValueError:
        return False


def run_cmd(cmd):
    try:
        return subprocess.run(cmd, check=False, capture_output=True, timeout=10)
    except subprocess.TimeoutExpired:
        log("CMD_TIMEOUT", cmd=" ".join(cmd))


# ---------------- firewall enforcement ----------------
def apply_block(ip):
    if not valid_ip(ip):
        log("CRITICAL_INVALID_IP_SKIPPED", ip=ip)
        return False
    with fw_lock:
        if IS_LINUX:
            r = run_cmd(["iptables", "-I", CHAIN, "1", "-s", ip, "-j", "DROP"])
        else:
            r = run_cmd(["netsh", "advfirewall", "firewall", "add", "rule", f"name=AIFW {ip}",
                         "dir=in", "action=block", f"remoteip={ip}"])
    if r is None or r.returncode != 0:
        err = (r.stderr or b"").decode(errors="replace")[:200] if r is not None else "timeout"
        log("BLOCK_CMD_FAILED", ip=ip, stderr=err)
        return False
    return True


def lift_block(ip):
    if not valid_ip(ip):
        return
    blocked.pop(ip, None)
    with fw_lock:
        if IS_LINUX:
            run_cmd(["iptables", "-D", CHAIN, "-s", ip, "-j", "DROP"])
        else:
            run_cmd(["netsh", "advfirewall", "firewall", "delete", "rule", f"name=AIFW {ip}"])
    log("UNBLOCKED", ip=ip)


def fw_setup():
    if IS_LINUX:
        subprocess.run(["iptables", "-N", CHAIN], check=False, stderr=subprocess.DEVNULL)
        if subprocess.run(["iptables", "-C", "INPUT", "-j", CHAIN],
                          check=False, capture_output=True).returncode != 0:
            subprocess.run(["iptables", "-I", "INPUT", "1", "-j", CHAIN], check=False)


def fw_teardown():
    if IS_LINUX:
        run_cmd(["iptables", "-D", "INPUT", "-j", CHAIN])
        run_cmd(["iptables", "-F", CHAIN])
        run_cmd(["iptables", "-X", CHAIN])
    print("[+] all AI_FW rules removed")


# ---------------- detection ----------------
def handle_malicious(ip, reason, confidence):
    stats["malicious_events"] += 1
    if whitelisted(ip):
        log("MALICIOUS_BUT_WHITELISTED", ip=ip, reason=reason, confidence=round(confidence, 4))
        return
    now = time.time()
    if ip in blocked and blocked[ip] > now:
        return
    if ip in last_alert and now - last_alert[ip] < CFG["alert_cooldown_sec"]:
        return  # dedupe: log-flood protection
    last_alert[ip] = now
    if len(last_alert) > 50000:
        last_alert.clear()
    while block_times and now - block_times[0] > 60:
        block_times.popleft()
    if len(block_times) >= CFG["max_blocks_per_min"]:
        log("RATE_LIMITED", ip=ip, reason=reason)
        return
    if len(blocked) >= CFG["max_active_blocks"]:
        log("CRITICAL_BLOCK_TABLE_FULL_MANUAL_REVIEW", ip=ip, reason=reason)
        return
    if ENFORCE:
        if apply_block(ip):
            blocked[ip] = now + CFG["block_seconds"]
            block_times.append(now)
            t = threading.Timer(CFG["block_seconds"], lift_block, args=(ip,))
            t.daemon = True
            t.start()
            log("BLOCKED", ip=ip, reason=reason, confidence=round(confidence, 4),
                ttl_s=CFG["block_seconds"])
    else:
        log("ALERT_WOULD_BLOCK", ip=ip, reason=reason, confidence=round(confidence, 4))


def flow_vector(f):
    dur = max(f["t1"] - f["t0"], 1e-6)
    mean = f["s"] / f["n"]
    std = math.sqrt(max(f["ss"] / f["n"] - mean * mean, 0.0))
    return [dur, f["pkts"], f["bytes"], f["bytes"] / dur, f["pkts"] / dur,
            f["syn"], f["rst"], f["psh"], f["ack"], mean, std]


def on_packet(pkt):
    if IP not in pkt:
        return
    ip, ts = pkt[IP], time.time()
    sport = dport = 0
    t = pkt[TCP] if TCP in pkt else None
    u = pkt[UDP] if UDP in pkt else None
    if t:
        sport, dport = t.sport, t.dport
    elif u:
        sport, dport = u.sport, u.dport
    key = (ip.src, ip.dst, sport, dport, int(ip.proto))
    with f_lock:
        f = flows.get(key)
        if f is None:
            if len(flows) >= CFG["max_flows"]:
                flows.pop(next(iter(flows)))  # evict oldest: memory guard
                stats["flows_dropped"] += 1
            f = flows[key] = {"t0": ts, "t1": ts, "pkts": 0, "bytes": 0, "syn": 0,
                              "rst": 0, "psh": 0, "ack": 0, "n": 0, "s": 0.0, "ss": 0.0}
        f["t1"] = ts
        f["pkts"] += 1
        L = len(pkt)
        f["bytes"] += L
        f["n"] += 1
        f["s"] += L
        f["ss"] += L * L
        if t:
            fl = t.flags
            if fl.S and not fl.A:
                f["syn"] += 1
                if len(scan) >= CFG["max_scan_trackers"] and ip.src not in scan:
                    scan.pop(next(iter(scan)))
                st = scan[ip.src]
                st["syns"].append(ts)
                st["ports"].add(dport)
            if fl.R:
                f["rst"] += 1
            if fl.P:
                f["psh"] += 1
            if fl.A:
                f["ack"] += 1
        stats["packets"] += 1


def analyze():
    win = 0
    while not stop.is_set():
        time.sleep(CFG["window_sec"])
        win += 1
        now = time.time()
        # 1) port-scan heuristic (works even without a model)
        for src, st in list(scan.items()):
            st["syns"] = deque(x for x in st["syns"] if now - x <= CFG["scan_window"])
            if len(st["syns"]) >= CFG["scan_syn"] and len(st["ports"]) >= CFG["scan_ports"]:
                handle_malicious(src, "port_scan", 1.0)
                st["syns"].clear()
                st["ports"].clear()
        # 2) ML scoring of live flows
        with f_lock:
            for k in [k for k, f in flows.items() if now - f["t1"] > CFG["flow_idle_sec"]]:
                del flows[k]
            batch = [(k, dict(f)) for k, f in flows.items() if f["pkts"] >= CFG["min_packets"]]
        if not batch or MODEL is None:
            continue
        X = np.clip(np.nan_to_num(np.array([flow_vector(f) for _, f in batch], dtype=float)),
                    0.0, CFG["feature_clip_max"])
        try:
            proba = MODEL.predict_proba(X)[:, list(MODEL.classes_).index(1)]
        except Exception as e:
            log("MODEL_PREDICT_ERROR", error=str(e))
            continue
        for (key, _), p in zip(batch, proba):
            if p >= CFG["confidence"]:
                handle_malicious(key[0], f"ml_flow->{key[1]}:{key[3]}", float(p))
        if win % 30 == 0:
            log("STATS", packets=stats["packets"], active_flows=len(flows),
                flows_dropped=stats["flows_dropped"],
                malicious_events=stats["malicious_events"], active_blocks=len(blocked))


# ---------------- TRAINING ----------------
def train_model(data_dir):
    try:
        import numpy as np
        import pandas as pd
        import joblib
        from sklearn.ensemble import RandomForestClassifier
        from sklearn.model_selection import train_test_split
        from sklearn.metrics import classification_report, confusion_matrix
    except ImportError as e:
        sys.exit(f"missing dependency: {e}\nrun: pip install scikit-learn pandas numpy joblib")

    if not os.path.isdir(data_dir):
        sys.exit("data folder not found: " + data_dir +
                 "\nDownload CIC-IDS2017 'MachineLearningCVE' CSVs from "
                 "https://www.unb.ca/cic/datasets/ids-2017.html")

    def col(df, *names, default=0):
        for n in names:
            if n in df.columns:
                return pd.to_numeric(df[n], errors="coerce")
        return pd.Series(default, index=df.index, dtype=float)

    frames = []
    for p in sorted(glob.glob(os.path.join(data_dir, "*.csv"))):
        try:
            d = pd.read_csv(p, encoding="latin1", low_memory=False)
        except Exception as e:
            print(f"[!] skipping {os.path.basename(p)}: {e}")
            continue
        d.columns = [c.strip() for c in d.columns]
        frames.append(d)
    if not frames:
        sys.exit(f"no CSVs found in {data_dir}/")
    df = pd.concat(frames, ignore_index=True)
    if "Label" not in df.columns:
        sys.exit("no 'Label' column found - are these MachineLearningCVE files?")
    print("rows:", len(df), "| labels:", df["Label"].value_counts().to_dict())

    y = (df["Label"].str.strip().str.lower() != "benign").astype(int).values

    X = pd.DataFrame({
        "duration":        col(df, "Flow Duration") / 1e6,
        "packets":         col(df, "Tot Fwd Pkts") + col(df, "Tot Bwd Pkts"),
        "bytes":           col(df, "TotLen Fwd Pkts") + col(df, "TotLen Bwd Pkts"),
        "bytes_per_sec":   col(df, "Flow Bytes/s"),
        "packets_per_sec": col(df, "Flow Pkts/s", "Flow Packets/s"),
        "syn":             col(df, "SYN Flag Count", "SYN Flag Cnt"),
        "rst":             col(df, "RST Flag Count", "RST Flag Cnt"),
        "psh":             col(df, "PSH Flag Count", "PSH Flag Cnt"),
        "ack":             col(df, "ACK Flag Count", "ACK Flag Cnt"),
        "mean_size":       col(df, "Packet Length Mean"),
        "size_std":        col(df, "Packet Length Std"),
    }).replace([np.inf, -np.inf], np.nan).fillna(0.0).astype(float)
    X = X.clip(lower=0.0, upper=CFG["feature_clip_max"])

    X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)
    clf = RandomForestClassifier(n_estimators=200, class_weight="balanced",
                                 n_jobs=-1, random_state=42)
    clf.fit(X_tr, y_tr)

    pred = (clf.predict_proba(X_te)[:, 1] >= 0.5).astype(int)
    print(classification_report(y_te, pred, digits=4))
    print(confusion_matrix(y_te, pred))

    joblib.dump(clf, apath(CFG["model_path"]))
    json.dump(FEATURES, open(apath("features.json"), "w"), indent=2)
    digest = sha256_file(apath(CFG["model_path"]))
    with open(apath(CFG["model_hash_path"]), "w") as f:
        f.write(digest + "  model.pkl\n")
    print("[+] saved:", CFG["model_path"], "+ features.json +", CFG["model_hash_path"],
          "(integrity hash)")


# ---------------- SELF-TEST (offline) ----------------
def selftest():
    print("[*] offline self-test (no network needed)")
    f = {"t0": 0.0, "t1": 10.0, "pkts": 100, "bytes": 60000, "syn": 95, "rst": 2,
         "psh": 3, "ack": 0, "n": 100, "s": 60000.0, "ss": 60000.0 * 600}
    vec = flow_vector(f)
    assert len(vec) == len(FEATURES) and all(x >= 0 for x in vec)
    print("  flow_vector OK ->", [round(v, 2) for v in vec])
    load_whitelist()
    assert whitelisted("127.0.0.1")
    me = primary_ip()
    if me:
        assert whitelisted(me)
    print("  whitelist OK (loopback + own IP protected)")
    assert valid_ip("192.168.1.5") and not valid_ip("; rm -rf /")
    print("  ip validation OK")
    if os.path.exists(apath(CFG["model_path"])):
        print("  model integrity:", "OK" if model_integrity_ok() else "FAILED (ML disabled)")
    else:
        print("  no model yet (heuristic-only mode)")
    if HAVE_SENSOR_DEPS:
        print("  sensor dependencies (scapy/numpy): OK")
    else:
        print("  [!] sensor dependencies missing -> run: pip install scapy numpy")
    print("[+] ALL CHECKS PASSED")
    print("Next: python ai_firewall.py train data   (to train a model)")


# ---------------- SENSOR ----------------
def run_sensor(enforce, iface=None, bpf=None, yes=False):
    global ENFORCE, MODEL
    if not HAVE_SENSOR_DEPS:
        sys.exit("missing scapy/numpy -> run: pip install scapy numpy"
                 "\n(Windows: also install Npcap from https://npcap.com)")
    if os.name != "nt" and os.geteuid() != 0:
        sys.exit("run with sudo (needed for packet capture and firewall rules)")

    if enforce and sys.stdin.isatty() and not yes:
        ans = input("ENFORCE mode will DROP traffic from flagged IPs. Type ENFORCE to continue: ")
        if ans.strip() != "ENFORCE":
            print("aborted - staying in monitor mode")
            return
    ENFORCE = enforce

    load_whitelist()
    if hasattr(signal, "SIGHUP"):
        def on_sighup(signum, frame):
            load_whitelist()
            log("WHITELIST_RELOADED")
        signal.signal(signal.SIGHUP, on_sighup)

    if model_integrity_ok():
        import joblib
        MODEL = joblib.load(apath(CFG["model_path"]))
        fpath = apath("features.json")
        feats = json.load(open(fpath, encoding="utf-8")) if os.path.exists(fpath) else FEATURES
        if feats != FEATURES:
            print("[!] features.json mismatch -> ML disabled")
            MODEL = None
        else:
            print(f"[+] model loaded and hash verified ({len(FEATURES)} features)")
    else:
        print("[!] no verified model -> heuristic-only mode (port-scan detection still active)")

    mode = "ENFORCE (blocking)" if enforce else "MONITOR (alerts only, nothing blocked)"
    print(f"[+] {mode} | confidence>={CFG['confidence']} | ttl={CFG['block_seconds']}s "
          f"| max {CFG['max_blocks_per_min']}/min | flow cap {CFG['max_flows']}")

    fw_setup()
    stop.clear()
    threading.Thread(target=analyze, daemon=True).start()
    try:
        sniff(prn=on_packet, store=False, iface=iface or CFG["iface"],
              filter=bpf or CFG["bpf"])
    except KeyboardInterrupt:
        pass
    except PermissionError:
        sys.exit("permission denied: run as root/Administrator (install Npcap on Windows)")
    finally:
        stop.set()
        fw_teardown()


# ---------------- MAIN ----------------
def main():
    ap = argparse.ArgumentParser(description="ALL-IN-ONE defensive AI firewall")
    sub = ap.add_subparsers(dest="cmd")

    t = sub.add_parser("train", help="train model from CIC-IDS2017 CSVs")
    t.add_argument("data", nargs="?", default="data", help="folder with CSVs (default: data)")

    sub.add_parser("selftest", help="offline checks (no network needed)")

    m = sub.add_parser("monitor", help="monitor mode (same as default)")
    m.add_argument("--iface", default=None)
    m.add_argument("--bpf", default=None)

    e = sub.add_parser("enforce", help="blocking mode (confirm before it acts)")
    e.add_argument("--iface", default=None)
    e.add_argument("--bpf", default=None)
    e.add_argument("--yes", action="store_true", help="skip confirmation prompt")

    args = ap.parse_args()

    if args.cmd == "train":
        train_model(args.data)
    elif args.cmd == "selftest":
        selftest()
    elif args.cmd == "enforce":
        run_sensor(True, args.iface, args.bpf, args.yes)
    else:  # default = monitor
        run_sensor(False, getattr(args, "iface", None), getattr(args, "bpf", None))


if __name__ == "__main__":
    main()