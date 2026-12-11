"""Supervised flow classifier (CICFlowMeter-style CSVs: CIC-IDS2017, UNSW-NB15, NSL-KDD).

    python -m app.ml.train path/to/flows.csv --label-col Label --out data/ml/metrics.json

Writes confusion matrix, ROC/PR curves and feature importances for the Analytics page.
"""
import argparse, json
from pathlib import Path


def train(csv_path: str, label_col: str = "Label", out: str = "data/ml/metrics.json", benign: str = "BENIGN", max_rows: int = 300_000):
    import numpy as np, pandas as pd
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.metrics import confusion_matrix, precision_recall_curve, precision_recall_fscore_support, roc_auc_score, roc_curve
    from sklearn.model_selection import train_test_split
    df = pd.read_csv(csv_path, nrows=max_rows)
    df.columns = [c.strip() for c in df.columns]
    y = (df[label_col].astype(str).str.strip().str.upper() != benign.upper()).astype(int)
    X = df.drop(columns=[label_col]).select_dtypes("number").replace([np.inf, -np.inf], np.nan).fillna(0)
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.3, stratify=y, random_state=7)
    m = RandomForestClassifier(n_estimators=150, n_jobs=-1, random_state=7).fit(Xtr, ytr)
    proba = m.predict_proba(Xte)[:, 1]
    pred = (proba >= 0.5).astype(int)
    p, r, f, _ = precision_recall_fscore_support(yte, pred, average="binary", zero_division=0)
    fpr, tpr, _ = roc_curve(yte, proba)
    pp, rr, _ = precision_recall_curve(yte, proba)
    k = max(1, len(fpr) // 100)
    res = {"dataset": Path(csv_path).name, "rows": int(len(df)), "precision": float(p), "recall": float(r), "f1": float(f),
           "roc_auc": float(roc_auc_score(yte, proba)), "confusion": confusion_matrix(yte, pred).tolist(),
           "roc": [fpr[::k].tolist(), tpr[::k].tolist()], "pr": [rr[::k].tolist(), pp[::k].tolist()],
           "top_features": sorted(zip(X.columns, m.feature_importances_.round(4).tolist(), strict=False), key=lambda t: -t[1])[:10]}
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text(json.dumps(res))
    return res


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("csv"); ap.add_argument("--label-col", default="Label")
    ap.add_argument("--out", default="data/ml/metrics.json"); a = ap.parse_args()
    print(json.dumps({k: v for k, v in train(a.csv, a.label_col, a.out).items() if k in ("precision", "recall", "f1", "roc_auc")}))
