"""Generates, deduplicates, and persists explainable anomaly alerts."""

from datetime import datetime, timedelta, timezone
import json
from typing import Any, Dict, List, Optional

import pandas as pd

from alerts.explanation_engine import explain_anomaly
from config.settings import MIN_SAMPLES_FOR_ML
from database.db_manager import DatabaseManager
from models.anomaly_detection import AnomalyDetector
from models.clustering import BehaviorClusterer
from models.model_training import ANOMALY_MODEL_PATH, CLUSTER_MODEL_PATH
from processing.feature_extraction import APP_FEATURE_COLUMNS, extract_app_features


class AlertGenerator:
    """Runs anomaly scoring over collected app/connection data and creates alerts."""

    def __init__(
        self,
        db_manager: Optional[DatabaseManager] = None,
        cooldown_minutes: int = 5,
    ) -> None:
        self.db = db_manager or DatabaseManager()
        self.cooldown_minutes = max(0, int(cooldown_minutes))

    def _recently_alerted(self, app_name: str, title: str, recent_alerts: pd.DataFrame, now_dt: datetime) -> bool:
        if recent_alerts.empty:
            return False
        matches = recent_alerts[
            (recent_alerts["app_name"] == app_name) & (recent_alerts["title"] == title)
        ]
        if matches.empty:
            return False
        latest_ts = pd.to_datetime(matches.iloc[0]["timestamp"], utc=True, errors="coerce")
        if pd.isna(latest_ts):
            return False
        return (now_dt - latest_ts.to_pydatetime()) < timedelta(minutes=self.cooldown_minutes)

    def evaluate_and_persist(
        self,
        hours: int = 24,
        score_threshold: float = 0.50,
    ) -> Dict[str, Any]:
        """Score recent application activity, persist anomalies, and emit deduplicated alerts."""
        app_df = self.db.get_app_usage(hours=hours)
        conn_df = self.db.get_connections(hours=hours, limit=5000)

        features, meta = extract_app_features(app_df, conn_df)
        if features.empty:
            return {"evaluated": 0, "anomalies_detected": 0, "alerts_created": 0}

        detector = AnomalyDetector.load(ANOMALY_MODEL_PATH)
        if detector is None or not detector.is_fitted_:
            detector = AnomalyDetector()
            if len(features) >= MIN_SAMPLES_FOR_ML:
                detector.fit(features)
                detector.save(ANOMALY_MODEL_PATH)

        scores = detector.score(features)

        clusterer = BehaviorClusterer.load(CLUSTER_MODEL_PATH)
        if clusterer is None or not clusterer.is_fitted_:
            if len(features) >= 4:
                clusterer = BehaviorClusterer().fit(features)
                clusterer.save(CLUSTER_MODEL_PATH)
        clusters = (
            clusterer.predict(features)
            if clusterer is not None and clusterer.is_fitted_
            else pd.DataFrame(index=features.index, data={"cluster_id": None, "cluster_label": None})
        )

        # Avoid re-inserting timestamps already evaluated in anomalies table
        existing_anoms = self.db.get_anomalies(hours=hours, limit=2000)
        seen_keys = set()
        if not existing_anoms.empty:
            for _, row in existing_anoms.iterrows():
                seen_keys.add((str(row["timestamp"]), str(row["app_name"])))

        recent_alerts = self.db.get_alerts(hours=max(1, hours), limit=500)
        anomalies_detected = 0
        alerts_created = 0

        for idx in features.index:
            score_row = scores.loc[idx].to_dict()
            if not bool(score_row["is_anomalous"]) or float(score_row["anomaly_score"]) < score_threshold:
                continue

            obs = meta.loc[idx].to_dict()
            key = (str(obs.get("timestamp", "")), str(obs.get("app_name", "")))
            if key in seen_keys:
                continue
            seen_keys.add(key)

            anomalies_detected += 1
            cluster_info = clusters.loc[idx].to_dict() if idx in clusters.index else {}
            app_name = str(obs.get("app_name", "unknown"))
            remote_ip = obs.get("sample_remote_ip")
            remote_port = obs.get("sample_remote_port")
            protocol = obs.get("sample_protocol") or "TCP"

            known_ips = self.db.get_known_remote_ips(app_name, before_timestamp=str(obs.get("timestamp", "")))
            is_new_dest = bool(remote_ip and known_ips and remote_ip not in known_ips)

            explanation = explain_anomaly(
                observation=obs,
                score_row=score_row,
                cluster_info=cluster_info,
                is_new_destination=is_new_dest,
            )

            feature_snapshot = {col: round(float(features.loc[idx, col]), 4) for col in APP_FEATURE_COLUMNS}
            cluster_id_val = cluster_info.get("cluster_id")
            cluster_id_int = int(cluster_id_val) if pd.notna(cluster_id_val) else None

            anomaly_id = self.db.insert_anomaly(
                {
                    "timestamp": obs.get("timestamp"),
                    "app_name": app_name,
                    "pid": int(obs["pid"]) if pd.notna(obs.get("pid")) else None,
                    "remote_ip": remote_ip,
                    "remote_port": int(remote_port) if pd.notna(remote_port) else None,
                    "protocol": protocol,
                    "anomaly_score": float(score_row["anomaly_score"]),
                    "severity": str(score_row["severity"]),
                    "model_name": str(score_row["model_name"]),
                    "cluster_id": cluster_id_int,
                    "feature_snapshot_json": json.dumps(feature_snapshot),
                    "explanation_json": json.dumps(explanation),
                    "is_anomalous": True,
                }
            )

            obs_dt = pd.to_datetime(obs.get("timestamp"), utc=True, errors="coerce")
            now_dt = obs_dt.to_pydatetime() if not pd.isna(obs_dt) else datetime.now(timezone.utc)

            if not self._recently_alerted(app_name, explanation["title"], recent_alerts, now_dt):
                self.db.insert_alert(
                    {
                        "timestamp": obs.get("timestamp"),
                        "severity": str(score_row["severity"]),
                        "title": explanation["title"],
                        "app_name": app_name,
                        "pid": int(obs["pid"]) if pd.notna(obs.get("pid")) else None,
                        "remote_ip": remote_ip,
                        "port": int(remote_port) if pd.notna(remote_port) else None,
                        "protocol": protocol,
                        "anomaly_score": float(score_row["anomaly_score"]),
                        "observed_behavior": explanation["observed_behavior"],
                        "explanation": explanation["explanation"],
                        "evidence_json": json.dumps(
                            {
                                "contributing_features": explanation["contributing_features"],
                                "destination": explanation["destination"],
                                "cluster_label": explanation["cluster_label"],
                                "feature_snapshot": feature_snapshot,
                            }
                        ),
                        "acknowledged": False,
                        "anomaly_id": anomaly_id,
                    }
                )
                alerts_created += 1
                recent_alerts = self.db.get_alerts(hours=max(1, hours), limit=500)

        return {
            "evaluated": int(len(features)),
            "anomalies_detected": anomalies_detected,
            "alerts_created": alerts_created,
        }
