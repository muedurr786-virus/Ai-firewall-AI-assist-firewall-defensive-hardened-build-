#!/usr/bin/env python3
"""Trains a Random Forest on CIC-IDS2017 CSVs -> model.pkl + features.json + model.sha256

1. Download the "MachineLearningCVE" CSVs from
   https://www.unb.ca/cic/datasets/ids-2017.html into ./data/
2. Run:  python train_model.py data
"""
import glob
import hashlib
import json
import os
import sys

import numpy as np
import pandas as pd
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix

DATA_DIR = sys.argv[1] if len(sys.argv) > 1 else "data"

FEATURES = ["duration", "packets", "bytes", "bytes_per_sec", "packets_per_sec",
            "syn", "rst", "psh", "ack", "mean_size", "size_std"]


def col(df, *names, default=0):
    for n in names:
        if n in df.columns:
            return pd.to_numeric(df[n], errors="coerce")
    return pd.Series(default, index=df.index, dtype=float)


def main():
    frames = []
    for p in sorted(glob.glob(os.path.join(DATA_DIR, "*.csv"))):
        try:
            d = pd.read_csv(p, encoding="latin1", low_memory=False)
        except Exception as e:
            print(f"[!] skipping {os.path.basename(p)}: {e}")
            continue
        d.columns = [c.strip() for c in d.columns]
        frames.append(d)
    if not frames:
        sys.exit(f"no CSVs found in {DATA_DIR}/ - download CIC-IDS2017 MachineLearningCVE first")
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
    X = X.clip(lower=0.0, upper=1e9)

    X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)
    clf = RandomForestClassifier(n_estimators=200, class_weight="balanced",
                                 n_jobs=-1, random_state=42)
    clf.fit(X_tr, y_tr)

    pred = (clf.predict_proba(X_te)[:, 1] >= 0.5).astype(int)
    print(classification_report(y_te, pred, digits=4))
    print(confusion_matrix(y_te, pred))

    joblib.dump(clf, "model.pkl")
    json.dump(FEATURES, open("features.json", "w"), indent=2)
    digest = hashlib.sha256(open("model.pkl", "rb").read()).hexdigest()
    with open("model.sha256", "w") as f:
        f.write(digest + "  model.pkl\n")
    print("[+] saved model.pkl, features.json, model.sha256 (integrity hash)")


if __name__ == "__main__":
    main()