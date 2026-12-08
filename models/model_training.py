"""Model training orchestration for Isolation Forest and K-Means."""

from pathlib import Path
from typing import Any, Dict, Optional

from config.settings import MIN_SAMPLES_FOR_ML, MODELS_DIR
from database.db_manager import DatabaseManager
from models.anomaly_detection import AnomalyDetector
from models.clustering import BehaviorClusterer
from models.model_evaluation import evaluate_unsupervised_models
from processing.feature_extraction import extract_app_features

ANOMALY_MODEL_PATH: Path = MODELS_DIR / "anomaly_detector.pkl"
CLUSTER_MODEL_PATH: Path = MODELS_DIR / "behavior_clusterer.pkl"


class ModelTrainingPipeline:
    """Trains, evaluates, and persists anomaly detection and clustering models."""

    def __init__(self, db_manager: Optional[DatabaseManager] = None) -> None:
        self.db = db_manager or DatabaseManager()

    def train_from_database(
        self,
        hours: Optional[int] = None,
        save_artifacts: bool = True,
    ) -> Dict[str, Any]:
        """Load historical application usage & connections, then fit ML models."""
        app_df = self.db.get_app_usage(hours=hours)
        conn_df = self.db.get_connections(hours=hours, limit=5000)

        features, meta = extract_app_features(app_df, conn_df)
        sample_count = len(features)
        if sample_count < MIN_SAMPLES_FOR_ML:
            return {
                "trained": False,
                "reason": f"Need at least {MIN_SAMPLES_FOR_ML} application samples; currently have {sample_count}.",
                "sample_count": sample_count,
            }

        detector = AnomalyDetector()
        detector.fit(features)
        scored = detector.score(features)

        clusterer = BehaviorClusterer()
        clusterer.fit(features)
        clustered = clusterer.predict(features)

        if save_artifacts:
            detector.save(ANOMALY_MODEL_PATH)
            clusterer.save(CLUSTER_MODEL_PATH)

        evaluation = evaluate_unsupervised_models(
            scaled_features=detector.preprocessor.transform(features),
            scores=scored,
            clusters=clustered,
        )

        return {
            "trained": True,
            "sample_count": sample_count,
            "detector": detector,
            "clusterer": clusterer,
            "scored": scored,
            "clustered": clustered,
            "meta": meta,
            "evaluation": evaluation,
        }
