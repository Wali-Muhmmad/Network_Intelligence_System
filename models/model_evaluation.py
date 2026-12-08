"""Model evaluation metrics for unsupervised clustering and labeled anomaly validation."""

from typing import Any, Dict, Sequence

import numpy as np
import pandas as pd
from sklearn.metrics import (
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
    silhouette_score,
)


def evaluate_unsupervised_models(
    scaled_features: np.ndarray,
    scores: pd.DataFrame,
    clusters: pd.DataFrame,
) -> Dict[str, Any]:
    """Compute unsupervised quality metrics for anomaly scoring and K-Means clusters."""
    anomaly_vals = scores["anomaly_score"].to_numpy(dtype=float) if not scores.empty else np.array([])
    anomaly_rate = float(scores["is_anomalous"].mean() * 100.0) if not scores.empty else 0.0

    silhouette: float = 0.0
    cluster_counts: Dict[str, int] = {}
    if not clusters.empty and len(scaled_features) >= 4:
        c_ids = clusters["cluster_id"].to_numpy()
        unique_clusters = np.unique(c_ids)
        if len(unique_clusters) >= 2 and len(unique_clusters) < len(scaled_features):
            try:
                silhouette = float(silhouette_score(scaled_features, c_ids))
            except Exception:
                silhouette = 0.0
        for label, cnt in clusters["cluster_label"].value_counts().items():
            cluster_counts[str(label)] = int(cnt)

    return {
        "sample_count": int(len(scores)),
        "anomaly_rate_pct": round(anomaly_rate, 2),
        "score_p50": round(float(np.percentile(anomaly_vals, 50)), 4) if len(anomaly_vals) else 0.0,
        "score_p90": round(float(np.percentile(anomaly_vals, 90)), 4) if len(anomaly_vals) else 0.0,
        "score_p95": round(float(np.percentile(anomaly_vals, 95)), 4) if len(anomaly_vals) else 0.0,
        "silhouette_score": round(silhouette, 4),
        "cluster_distribution": cluster_counts,
    }


def evaluate_against_labels(
    y_true: Sequence[int],
    anomaly_scores: Sequence[float],
    threshold: float = 0.50,
) -> Dict[str, Any]:
    """Evaluate anomaly detector predictions against ground-truth binary labels (1=anomaly)."""
    y_arr = np.asarray(y_true, dtype=int)
    s_arr = np.asarray(anomaly_scores, dtype=float)
    y_pred = (s_arr >= threshold).astype(int)

    tn, fp, fn, tp = confusion_matrix(y_arr, y_pred, labels=[0, 1]).ravel()
    roc_auc = None
    if len(np.unique(y_arr)) == 2:
        roc_auc = round(float(roc_auc_score(y_arr, s_arr)), 4)

    return {
        "precision": round(float(precision_score(y_arr, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_arr, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_arr, y_pred, zero_division=0)), 4),
        "roc_auc": roc_auc,
        "tp": int(tp),
        "fp": int(fp),
        "tn": int(tn),
        "fn": int(fn),
    }
