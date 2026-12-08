"""K-Means behavioral clustering for network activity profiling."""

from pathlib import Path
import pickle
from typing import Dict, Optional, Union

import numpy as np
import pandas as pd
from sklearn.cluster import KMeans

from config.settings import KMEANS_N_CLUSTERS, RANDOM_STATE
from processing.data_preprocessing import FeaturePreprocessor


class BehaviorClusterer:
    """Groups network activity intervals into interpretable behavioral clusters."""

    def __init__(
        self,
        n_clusters: int = KMEANS_N_CLUSTERS,
        random_state: int = RANDOM_STATE,
    ) -> None:
        self.requested_clusters = max(1, int(n_clusters))
        self.random_state = int(random_state)
        self.preprocessor = FeaturePreprocessor()
        self.model: Optional[KMeans] = None
        self.cluster_labels_: Dict[int, str] = {}
        self.is_fitted_: bool = False

    def fit(self, features: pd.DataFrame) -> "BehaviorClusterer":
        """Fit K-Means on extracted network features."""
        if features is None or len(features) < 2:
            raise ValueError("At least 2 samples are required for clustering.")

        x_scaled = self.preprocessor.fit_transform(features)
        unique_rows = max(1, len(np.unique(np.round(x_scaled, 6), axis=0)))
        effective_k = min(self.requested_clusters, unique_rows, max(1, len(features) // 2))
        effective_k = max(1, effective_k)

        self.model = KMeans(n_clusters=effective_k, random_state=self.random_state, n_init="auto")
        cluster_ids = self.model.fit_predict(x_scaled)
        self.cluster_labels_ = self._assign_cluster_names(features, cluster_ids)
        self.is_fitted_ = True
        return self

    @staticmethod
    def _assign_cluster_names(features: pd.DataFrame, cluster_ids: np.ndarray) -> Dict[int, str]:
        """Generate descriptive labels for each discovered K-Means cluster."""
        df = features.copy()
        df["_cluster"] = cluster_ids
        summary = df.groupby("_cluster").mean(numeric_only=True)

        labels: Dict[int, str] = {}
        global_recv = float(df["bytes_recv"].mean()) if "bytes_recv" in df.columns else 0.0
        global_sent = float(df["bytes_sent"].mean()) if "bytes_sent" in df.columns else 0.0
        global_conn = float(df["active_connections"].mean()) if "active_connections" in df.columns else 0.0

        for cid, row in summary.iterrows():
            recv = float(row.get("bytes_recv", 0.0))
            sent = float(row.get("bytes_sent", 0.0))
            conns = float(row.get("active_connections", 0.0))

            if sent > max(global_sent * 1.5, recv * 1.2):
                labels[int(cid)] = "High Outbound / Upload"
            elif recv > max(global_recv * 1.5, 1024.0):
                labels[int(cid)] = "Heavy Download / Streaming"
            elif conns > max(global_conn * 1.5, 5.0):
                labels[int(cid)] = "High Concurrency / Multi-Socket"
            else:
                labels[int(cid)] = "Baseline / Routine Traffic"
        return labels

    def predict(self, features: pd.DataFrame) -> pd.DataFrame:
        """Assign cluster IDs, human labels, and centroid distances."""
        if not self.is_fitted_ or self.model is None:
            raise RuntimeError("BehaviorClusterer must be fitted before calling predict().")
        if features.empty:
            return pd.DataFrame(columns=["cluster_id", "cluster_label", "centroid_distance"])

        x_scaled = self.preprocessor.transform(features)
        cluster_ids = self.model.predict(x_scaled)
        distances = np.linalg.norm(x_scaled - self.model.cluster_centers_[cluster_ids], axis=1)
        labels = [self.cluster_labels_.get(int(cid), f"Cluster {int(cid)}") for cid in cluster_ids]
        return pd.DataFrame(
            {
                "cluster_id": cluster_ids.astype(int),
                "cluster_label": labels,
                "centroid_distance": np.round(distances, 4),
            },
            index=features.index,
        )

    def save(self, path: Union[str, Path]) -> None:
        """Save fitted clusterer to disk."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("wb") as handle:
            pickle.dump(self, handle)

    @classmethod
    def load(cls, path: Union[str, Path]) -> Optional["BehaviorClusterer"]:
        """Load persisted clusterer from disk if available."""
        target = Path(path)
        if not target.exists():
            return None
        with target.open("rb") as handle:
            obj = pickle.load(handle)
        return obj if isinstance(obj, cls) else None
