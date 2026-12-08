"""Isolation Forest + statistical ensemble anomaly detection."""

from pathlib import Path
import pickle
from typing import Any, Dict, List, Optional, Tuple, Union

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

from config.settings import (
    ISOLATION_FOREST_CONTAMINATION,
    MIN_SAMPLES_FOR_ML,
    RANDOM_STATE,
    SEVERITY_THRESHOLDS,
    ZSCORE_THRESHOLD,
)
from processing.data_preprocessing import FeaturePreprocessor


def score_to_severity(score: float) -> str:
    """Map normalized anomaly score in [0, 1] to a severity label."""
    if score >= SEVERITY_THRESHOLDS["CRITICAL"]:
        return "CRITICAL"
    if score >= SEVERITY_THRESHOLDS["HIGH"]:
        return "HIGH"
    if score >= SEVERITY_THRESHOLDS["MEDIUM"]:
        return "MEDIUM"
    return "LOW"


class AnomalyDetector:
    """Combines Isolation Forest and statistical Z-score checks with feature attributions."""

    def __init__(
        self,
        contamination: float = ISOLATION_FOREST_CONTAMINATION,
        zscore_threshold: float = ZSCORE_THRESHOLD,
        random_state: int = RANDOM_STATE,
    ) -> None:
        self.contamination = float(contamination)
        self.zscore_threshold = float(zscore_threshold)
        self.random_state = int(random_state)
        self.preprocessor = FeaturePreprocessor()
        self.model = IsolationForest(
            n_estimators=150,
            contamination=self.contamination,
            random_state=self.random_state,
            n_jobs=1,
        )
        self.feature_medians_: Dict[str, float] = {}
        self.feature_stds_: Dict[str, float] = {}
        self.score_min_: float = -0.3
        self.score_max_: float = 0.3
        self.is_fitted_: bool = False

    def fit(self, features: pd.DataFrame) -> "AnomalyDetector":
        """Fit scaler and Isolation Forest on historical feature vectors."""
        if features is None or len(features) < MIN_SAMPLES_FOR_ML:
            raise ValueError(f"At least {MIN_SAMPLES_FOR_ML} samples are required to train Isolation Forest.")

        x_scaled = self.preprocessor.fit_transform(features)
        self.model.fit(x_scaled)

        # Store raw baseline stats for human-readable feature contributions
        for col in self.preprocessor.feature_names_:
            vals = pd.to_numeric(features[col], errors="coerce").fillna(0.0)
            self.feature_medians_[col] = float(vals.median())
            self.feature_stds_[col] = max(float(vals.std(ddof=0)), 1e-6)

        raw_scores = self.model.decision_function(x_scaled)
        self.score_min_ = float(np.percentile(raw_scores, 1))
        self.score_max_ = float(np.percentile(raw_scores, 99))
        if self.score_max_ <= self.score_min_:
            self.score_max_ = self.score_min_ + 1e-3
        self.is_fitted_ = True
        return self

    def _normalize_iforest_scores(self, raw_scores: np.ndarray) -> np.ndarray:
        """Convert Isolation Forest decision_function (lower=anomalous) to [0, 1] (higher=anomalous)."""
        span = max(self.score_max_ - self.score_min_, 1e-6)
        norm = (self.score_max_ - raw_scores) / span
        return np.clip(norm, 0.0, 1.0)

    def _statistical_scores(self, features: pd.DataFrame) -> Tuple[np.ndarray, List[List[Dict[str, Any]]]]:
        """Compute statistical anomaly score and top contributing features per row."""
        if features.empty:
            return np.array([]), []

        cols = self.preprocessor.feature_names_ or list(features.columns)
        z_matrix = np.zeros((len(features), len(cols)), dtype=float)
        for j, col in enumerate(cols):
            vals = pd.to_numeric(features[col], errors="coerce").fillna(0.0).to_numpy(dtype=float)
            med = self.feature_medians_.get(col, float(np.median(vals)))
            std = max(self.feature_stds_.get(col, float(np.std(vals))), 1e-6)
            z_matrix[:, j] = np.abs(vals - med) / std

        max_z = np.max(z_matrix, axis=1)
        stat_scores = np.clip(max_z / (self.zscore_threshold * 2.0), 0.0, 1.0)

        contributions: List[List[Dict[str, Any]]] = []
        for i in range(len(features)):
            order = np.argsort(-z_matrix[i])[:4]
            row_contribs = []
            for j in order:
                col = cols[j]
                row_contribs.append(
                    {
                        "feature": col,
                        "observed": round(float(features.iloc[i][col]), 3),
                        "baseline_median": round(float(self.feature_medians_.get(col, 0.0)), 3),
                        "z_deviation": round(float(z_matrix[i, j]), 2),
                    }
                )
            contributions.append(row_contribs)
        return stat_scores, contributions

    def score(self, features: pd.DataFrame) -> pd.DataFrame:
        """Score observations and return anomaly scores, flags, severities, and top features."""
        if features is None or features.empty:
            return pd.DataFrame(
                columns=["anomaly_score", "iforest_score", "statistical_score", "is_anomalous", "severity", "top_features"]
            )

        stat_scores, contributions = self._statistical_scores(features)

        if self.is_fitted_:
            x_scaled = self.preprocessor.transform(features)
            raw_if = self.model.decision_function(x_scaled)
            if_preds = self.model.predict(x_scaled)  # -1 = anomaly, 1 = normal
            if_scores = self._normalize_iforest_scores(raw_if)
            combined = np.clip(0.65 * if_scores + 0.35 * stat_scores, 0.0, 1.0)
            is_anomalous = (if_preds == -1) | (combined >= SEVERITY_THRESHOLDS["MEDIUM"])
            model_name = "IsolationForest+ZScore"
        else:
            if_scores = np.zeros(len(features), dtype=float)
            combined = stat_scores
            is_anomalous = stat_scores >= SEVERITY_THRESHOLDS["MEDIUM"]
            model_name = "StatisticalZScore"

        severities = [score_to_severity(float(s)) for s in combined]
        return pd.DataFrame(
            {
                "anomaly_score": np.round(combined, 4),
                "iforest_score": np.round(if_scores, 4),
                "statistical_score": np.round(stat_scores, 4),
                "is_anomalous": is_anomalous.astype(bool),
                "severity": severities,
                "model_name": model_name,
                "top_features": contributions,
            },
            index=features.index,
        )

    def save(self, path: Union[str, Path]) -> None:
        """Persist detector state to disk."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("wb") as handle:
            pickle.dump(self, handle)

    @classmethod
    def load(cls, path: Union[str, Path]) -> Optional["AnomalyDetector"]:
        """Load persisted detector from disk if available."""
        target = Path(path)
        if not target.exists():
            return None
        with target.open("rb") as handle:
            obj = pickle.load(handle)
        return obj if isinstance(obj, cls) else None
