#!/usr/bin/env python3
"""
Standalone reproduction of the AI IDS training pipeline for thesis evaluation.

This script is deliberately self-contained: it copies the feature contract from
ai/cic_features.py (FEATURE_NAMES, CSV_COLUMN_MAP, protocol derivation) instead
of importing the package, so it can be run on its own.

Pipeline (mirrors ai/train_ids_models.py + ai/retrainer.py + ai/classifier.py):

  1. Load ai/data/cic_ids.csv, strip headers, binary-map Label (BENIGN=0,
     anything else = attack=1), extract the 18 CIC-aligned features.
  2. Stratified 70/30 train-test split, then StandardScaler fit on train only.
  3. SMOTE on the *training* partition only (never on the test set).
  4. RandomForestClassifier(n_estimators=200, max_depth=None,
     class_weight="balanced_subsample", random_state=42, n_jobs=-1) fitted on
     the SMOTE-resampled scaled training data.
  5. IsolationForest(contamination=0.03, n_estimators=200, random_state=42,
     n_jobs=-1) fitted on the real (pre-SMOTE) benign training rows only,
     exactly like ai/retrainer.py::_fit_isolation_forest.
  6. Hybrid scoring exactly like ai/classifier.py::predict -- per-row
     RF-weighted / ISO-weighted blend, the low-RF ISO cap, and the
     safe/suspicious/dangerous label boundaries. A row is counted as a
     predicted attack when the hybrid label is "suspicious" or "dangerous".
  7. Evaluation on the untouched test partition: weighted precision/recall/F1,
     accuracy, false positive rate and the confusion matrix, printed as
     Markdown.

Usage:
    .venv/bin/python evaluate_cicids_hybrid.py
    .venv/bin/python evaluate_cicids_hybrid.py --max-rows 150000 --out-md results.md
"""

from __future__ import annotations

import argparse
import sys
import time
import warnings
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

warnings.filterwarnings(
    "ignore",
    message=r"`sklearn.utils.parallel.delayed` should be used with",
    category=UserWarning,
    module=r"sklearn\.utils\.parallel",
)

try:
    from imblearn.over_sampling import SMOTE
except ImportError:  # pragma: no cover
    sys.exit(
        "imbalanced-learn is required for SMOTE. Install it with:\n"
        "  .venv/bin/python -m pip install imbalanced-learn"
    )

ROOT = Path(__file__).resolve().parent
DEFAULT_CSV = ROOT / "ai" / "data" / "cic_ids.csv"

RANDOM_STATE = 42
TEST_SIZE = 0.30

# ---- Copied from ai/cic_features.py (feature contract) -----------------------
FEATURE_NAMES: list[str] = [
    "destination_port",
    "flow_duration_us",
    "total_fwd_packets",
    "total_bwd_packets",
    "total_fwd_bytes",
    "total_bwd_bytes",
    "flow_bytes_per_s",
    "flow_packets_per_s",
    "fwd_packets_per_s",
    "bwd_packets_per_s",
    "syn_flag_count",
    "ack_flag_count",
    "rst_flag_count",
    "fin_flag_count",
    "psh_flag_count",
    "packet_length_mean",
    "packet_length_std",
    "protocol",
]

CSV_COLUMN_MAP: dict[str, str] = {
    "destination_port": "Destination Port",
    "flow_duration_us": "Flow Duration",
    "total_fwd_packets": "Total Fwd Packets",
    "total_bwd_packets": "Total Backward Packets",
    "total_fwd_bytes": "Total Length of Fwd Packets",
    "total_bwd_bytes": "Total Length of Bwd Packets",
    "flow_bytes_per_s": "Flow Bytes/s",
    "flow_packets_per_s": "Flow Packets/s",
    "fwd_packets_per_s": "Fwd Packets/s",
    "bwd_packets_per_s": "Bwd Packets/s",
    "syn_flag_count": "SYN Flag Count",
    "ack_flag_count": "ACK Flag Count",
    "rst_flag_count": "RST Flag Count",
    "fin_flag_count": "FIN Flag Count",
    "psh_flag_count": "PSH Flag Count",
    "packet_length_mean": "Packet Length Mean",
    "packet_length_std": "Packet Length Std",
}

MIN_ISOLATION_FOREST_SAMPLES = 200

_IANA_TO_SENSOR_PROTOCOL = {6: 1, 17: 2, 1: 3}

# Suspicious/dangerous boundaries from ai/classifier.py.
SUSPICIOUS_SCORE = 0.48
DANGEROUS_SCORE = 0.72


def derive_protocol(data: pd.DataFrame) -> pd.Series:
    """Map IANA protocol numbers to the sensor encoding: 0=other, 1=TCP, 2=UDP, 3=ICMP."""
    if "Protocol" in data.columns:
        return data["Protocol"].map(_IANA_TO_SENSOR_PROTOCOL).fillna(0).astype(int)

    flag_cols = [
        CSV_COLUMN_MAP[k]
        for k in (
            "syn_flag_count",
            "ack_flag_count",
            "rst_flag_count",
            "fin_flag_count",
            "psh_flag_count",
        )
    ]
    if not all(col in data.columns for col in flag_cols):
        return pd.Series(1, index=data.index)  # default TCP

    tcp_flags = data[flag_cols].fillna(0).sum(axis=1)
    return pd.Series(np.where(tcp_flags > 0, 1, 2), index=data.index)


def clean_feature_matrix(values: np.ndarray) -> np.ndarray:
    arr = np.asarray(values, dtype=float)
    if arr.ndim == 1:
        arr = arr.reshape(1, -1)
    return np.nan_to_num(arr, nan=0.0, posinf=0.0, neginf=0.0)


def require_columns(df: pd.DataFrame) -> None:
    missing = [c for c in CSV_COLUMN_MAP.values() if c not in df.columns]
    if missing:
        raise ValueError("Dataset is missing required CIC columns: " + ", ".join(missing))


def features_from_dataframe(df: pd.DataFrame) -> pd.DataFrame:
    require_columns(df)
    out = pd.DataFrame(index=df.index)
    for feat, csv_col in CSV_COLUMN_MAP.items():
        out[feat] = df[csv_col]
    out["protocol"] = derive_protocol(df)
    return out[FEATURE_NAMES]


def load_dataset(csv_path: Path, max_rows: int | None) -> tuple[np.ndarray, np.ndarray]:
    """Load only the columns we need, then map labels to 0=benign / 1=attack."""
    raw_header = pd.read_csv(csv_path, nrows=0)
    # Header cells carry padding/CRLF artefacts; map stripped -> original name.
    by_stripped = {str(c).strip(): c for c in raw_header.columns}

    if "Label" not in by_stripped:
        raise ValueError(f"{csv_path} has no 'Label' column")

    wanted: list[str] = []
    for col in CSV_COLUMN_MAP.values():
        original = by_stripped.get(col)
        if original is not None:
            wanted.append(original)
    if "Protocol" in by_stripped:
        wanted.append(by_stripped["Protocol"])
    wanted.append(by_stripped["Label"])

    print(f"[load] reading {csv_path} (max_rows={max_rows or 'all'}) ...", flush=True)
    df = pd.read_csv(csv_path, usecols=wanted, nrows=max_rows, low_memory=False)
    df.columns = df.columns.str.strip()

    raw_labels = df["Label"].astype(str).str.strip().str.upper()
    y = (raw_labels != "BENIGN").to_numpy(dtype=np.int8)

    X = clean_feature_matrix(features_from_dataframe(df).to_numpy())
    # float32 halves memory; it does not change RF/ISO semantics.
    X = X.astype(np.float32)

    benign = int((y == 0).sum())
    attack = int((y == 1).sum())
    print(f"[load] rows={len(y)} benign={benign} attack={attack}", flush=True)
    if benign == 0 or attack == 0:
        raise ValueError("Both classes are required (BENIGN + at least one attack label)")
    return X, y


def hybrid_scores(rf_prob: np.ndarray, anomaly_strength: np.ndarray) -> np.ndarray:
    """Vectorized copy of the blending maths in ai/classifier.py::predict."""
    weights_rf = np.select(
        [rf_prob > 0.80, rf_prob < 0.20, rf_prob < 0.45],
        [0.78, 0.30, 0.42],
        default=0.58,
    )
    weights_iso = 1.0 - weights_rf
    base = (weights_rf * rf_prob) + (weights_iso * anomaly_strength)

    # Fishy RF-benign rows get their anomaly contribution capped at 0.40.
    capped = (rf_prob < 0.22) & (anomaly_strength > 0.48)
    base = np.where(
        capped,
        (weights_rf * rf_prob) + (weights_iso * np.minimum(anomaly_strength, 0.40)),
        base,
    )
    return np.clip(base, 0.0, 1.0)


def combined_predictions(
    rf: RandomForestClassifier,
    iso: IsolationForest,
    X_scaled: np.ndarray,
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Return (predicted_attack, hybrid_score, rf_attack_probability)."""
    proba = rf.predict_proba(X_scaled)
    cls = np.asarray(rf.classes_)
    attack_idx = int(np.where(cls == 1)[0][0]) if np.any(cls == 1) else -1
    rf_prob = proba[:, attack_idx] if attack_idx >= 0 else np.zeros(len(X_scaled))

    iso_pred = iso.predict(X_scaled)
    raw = iso.decision_function(X_scaled)
    iso_score = 1.0 / (1.0 + np.exp(-raw))
    anomaly_strength = np.where(iso_pred == -1, 1.0 - iso_score, 0.0)

    score = hybrid_scores(rf_prob, anomaly_strength)
    # "suspicious" or worse => counted as an attack detection.
    predicted = (score > SUSPICIOUS_SCORE) | (
        (rf_prob > 0.55) & (anomaly_strength >= 0.30)
    )
    return predicted.astype(np.int8), score, rf_prob


def binary_metrics(y_true: np.ndarray, y_pred: np.ndarray) -> dict[str, float]:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    return {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision_weighted": float(
            precision_score(y_true, y_pred, average="weighted", zero_division=0)
        ),
        "recall_weighted": float(
            recall_score(y_true, y_pred, average="weighted", zero_division=0)
        ),
        "f1_weighted": float(f1_score(y_true, y_pred, average="weighted", zero_division=0)),
        "fpr": float(fpr),
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
        "tp": int(tp),
    }


def metrics_table(title: str, m: dict[str, float]) -> str:
    total = m["tn"] + m["fp"] + m["fn"] + m["tp"]
    return f"""### {title}

| Metric | Value |
|---|---|
| Accuracy | {m['accuracy']:.4f} ({m['accuracy'] * 100:.2f}%) |
| Precision (weighted) | {m['precision_weighted']:.4f} ({m['precision_weighted'] * 100:.2f}%) |
| Recall (weighted) | {m['recall_weighted']:.4f} ({m['recall_weighted'] * 100:.2f}%) |
| F1-Score (weighted) | {m['f1_weighted']:.4f} ({m['f1_weighted'] * 100:.2f}%) |
| False Positive Rate (FPR) | {m['fpr']:.4f} ({m['fpr'] * 100:.2f}%) |

**Confusion matrix** (n = {total})

| | Predicted benign | Predicted attack |
|---|---:|---:|
| **Actual benign** | {m['tn']} (TN) | {m['fp']} (FP) |
| **Actual attack** | {m['fn']} (FN) | {m['tp']} (TP) |
"""


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--csv", type=Path, default=DEFAULT_CSV)
    p.add_argument("--max-rows", type=int, default=None, help="Limit loaded rows (debug runs)")
    p.add_argument("--test-size", type=float, default=TEST_SIZE)
    p.add_argument("--random-state", type=int, default=RANDOM_STATE)
    p.add_argument("--n-estimators", type=int, default=200)
    p.add_argument("--iso-contamination", type=float, default=0.03)
    p.add_argument("--no-smote", action="store_true")
    p.add_argument("--out-md", type=Path, default=None, help="Also write the Markdown report here")
    return p.parse_args()


def main() -> int:
    args = parse_args()
    if not args.csv.is_file():
        sys.exit(f"CSV not found: {args.csv}")
    if not 0.0 < args.iso_contamination <= 0.5:
        sys.exit("--iso-contamination must be in (0, 0.5]")

    started = time.time()
    X, y = load_dataset(args.csv, args.max_rows)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y,
        test_size=args.test_size,
        random_state=args.random_state,
        stratify=y,
    )
    del X

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train).astype(np.float32)
    X_test_scaled = scaler.transform(X_test).astype(np.float32)
    del X_train, X_test

    train_benign_before = int((y_train == 0).sum())
    train_attack_before = int((y_train == 1).sum())

    if args.no_smote:
        X_fit, y_fit = X_train_scaled, y_train
        smote_line = "SMOTE disabled (--no-smote)"
    else:
        smote = SMOTE(random_state=args.random_state)
        X_fit, y_fit = smote.fit_resample(X_train_scaled, y_train)
        X_fit = np.asarray(X_fit, dtype=np.float32)
        y_fit = np.asarray(y_fit, dtype=np.int8)
        smote_line = (
            f"SMOTE: {train_benign_before} benign / {train_attack_before} attack "
            f"-> {int((y_fit == 0).sum())} / {int((y_fit == 1).sum())} (training only)"
        )

    print(f"[smote] {smote_line}", flush=True)
    print("[fit] RandomForest ...", flush=True)
    rf = RandomForestClassifier(
        n_estimators=args.n_estimators,
        max_depth=None,
        class_weight="balanced_subsample",
        random_state=args.random_state,
        n_jobs=-1,
    )
    rf.fit(X_fit, y_fit)

    # ISO sees real benign rows only, pre-SMOTE, exactly like the retrainer.
    normal_train = X_train_scaled[y_train == 0]
    iso: IsolationForest | None = None
    if len(normal_train) >= MIN_ISOLATION_FOREST_SAMPLES:
        print(f"[fit] IsolationForest on {len(normal_train)} benign rows ...", flush=True)
        iso = IsolationForest(
            contamination=args.iso_contamination,
            n_estimators=200,
            random_state=args.random_state,
            n_jobs=-1,
        ).fit(normal_train)
    else:
        print(
            f"[warn] only {len(normal_train)} benign train rows, ISO needs "
            f"{MIN_ISOLATION_FOREST_SAMPLES}; RF-only metrics reported"
        )

    if iso is not None:
        combined_pred, _, _ = combined_predictions(rf, iso, X_test_scaled)
        combined = binary_metrics(y_test, combined_pred)

    rf_pred = rf.predict(X_test_scaled).astype(np.int8)
    rf_only = binary_metrics(y_test, rf_pred)

    iso_only = None
    if iso is not None:
        iso_only = binary_metrics(y_test, (iso.predict(X_test_scaled) == -1).astype(np.int8))

    elapsed = time.time() - started
    test_total = len(y_test)
    test_benign = int((y_test == 0).sum())
    test_attack = int((y_test == 1).sum())

    header = f"""## Hybrid RF + Isolation Forest results — CICIDS2017

**Split:** stratified {int((1 - args.test_size) * 100)}/{int(args.test_size * 100)} train-test split
of CICIDS2017 (`random_state={args.random_state}`), SMOTE applied to the training
partition only.

| Item | Value |
|---|---|
| Dataset | `{args.csv}` |
| Rows loaded | {len(y):,} |
| Benign / attack in loaded data | {(y == 0).sum():,} / {(y == 1).sum():,} |
| Training rows before resampling | {len(y_train):,} |
| Training rows after resampling | {len(y_fit):,} |
| Test rows (untouched) | {test_total:,} |
| Test benign / attack | {test_benign:,} / {test_attack:,} |
| Random Forest | n_estimators={args.n_estimators}, max_depth=None, class_weight=balanced_subsample |
| Isolation Forest | n_estimators=200, contamination={args.iso_contamination}, benign-only fit |
| Attack threshold | hybrid score > {SUSPICIOUS_SCORE} or (RF prob > 0.55 and anomaly >= 0.30) |
| Runtime | {elapsed:.1f}s |
"""

    if iso is not None:
        main_table = metrics_table("Combined RF + Isolation Forest (primary result)", combined)
    else:
        main_table = metrics_table("Random Forest only (ISO unavailable)", rf_only)

    appendix = ["### Component breakdown", "", metrics_table("Random Forest alone", rf_only)]
    if iso_only is not None:
        appendix.append(metrics_table("Isolation Forest alone", iso_only))

    report = "\n".join(
        [header, main_table, *appendix, f"_Generated {time.strftime('%Y-%m-%d %H:%M:%S')}_", ""]
    )
    print("\n" + report)

    if args.out_md is not None:
        args.out_md.write_text(report, encoding="utf-8")
        print(f"[done] Markdown written to {args.out_md}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
