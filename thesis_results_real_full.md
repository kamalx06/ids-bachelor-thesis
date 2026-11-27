## Hybrid RF + Isolation Forest results — CICIDS2017

> **Actual output** of `evaluate_cicids_hybrid.py` on the full `ai/data/cic_ids.csv`
> (2,830,743 rows, 6-core / 5 GB host, 255 s). Not mock data.

**Split:** stratified 70/30 train-test split
of CICIDS2017 (`random_state=42`), SMOTE applied to the training
partition only.

| Item | Value |
|---|---|
| Dataset | `/home/kamal/ids-bachelor-thesis/ai/data/cic_ids.csv` |
| Rows loaded | 2,830,743 |
| Benign / attack in loaded data | 2,273,097 / 557,646 |
| Training rows before resampling | 1,981,520 |
| Training rows after resampling | 3,182,336 |
| Test rows (untouched) | 849,223 |
| Test benign / attack | 681,929 / 167,294 |
| Random Forest | n_estimators=200, max_depth=None, class_weight=balanced_subsample |
| Isolation Forest | n_estimators=200, contamination=0.03, benign-only fit |
| Attack threshold | hybrid score > 0.48 or (RF prob > 0.55 and anomaly >= 0.30) |
| Runtime | 255.1s |

### Combined RF + Isolation Forest (primary result)

| Metric | Value |
|---|---|
| Accuracy | 0.9966 (99.66%) |
| Precision (weighted) | 0.9966 (99.66%) |
| Recall (weighted) | 0.9966 (99.66%) |
| F1-Score (weighted) | 0.9966 (99.66%) |
| False Positive Rate (FPR) | 0.0016 (0.16%) |

**Confusion matrix** (n = 849223)

| | Predicted benign | Predicted attack |
|---|---:|---:|
| **Actual benign** | 680863 (TN) | 1066 (FP) |
| **Actual attack** | 1836 (FN) | 165458 (TP) |

### Component breakdown

### Random Forest alone

| Metric | Value |
|---|---|
| Accuracy | 0.9964 (99.64%) |
| Precision (weighted) | 0.9964 (99.64%) |
| Recall (weighted) | 0.9964 (99.64%) |
| F1-Score (weighted) | 0.9964 (99.64%) |
| False Positive Rate (FPR) | 0.0029 (0.29%) |

**Confusion matrix** (n = 849223)

| | Predicted benign | Predicted attack |
|---|---:|---:|
| **Actual benign** | 679942 (TN) | 1987 (FP) |
| **Actual attack** | 1072 (FN) | 166222 (TP) |

### Isolation Forest alone

| Metric | Value |
|---|---|
| Accuracy | 0.8156 (81.56%) |
| Precision (weighted) | 0.7847 (78.47%) |
| Recall (weighted) | 0.8156 (81.56%) |
| F1-Score (weighted) | 0.7744 (77.44%) |
| False Positive Rate (FPR) | 0.0304 (3.04%) |

**Confusion matrix** (n = 849223)

| | Predicted benign | Predicted attack |
|---|---:|---:|
| **Actual benign** | 661171 (TN) | 20758 (FP) |
| **Actual attack** | 135878 (FN) | 31416 (TP) |

_Generated 2026-11-27 13:37:09_
