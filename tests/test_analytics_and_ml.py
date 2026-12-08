"""Tests for feature extraction, pattern mining, ML anomaly detection, alerts, and reports."""

from datetime import datetime, timedelta, timezone

import numpy as np

from alerts.alert_generator import AlertGenerator
from analytics.application_analysis import rank_applications
from analytics.historical_analysis import build_historical_series
from analytics.pattern_mining import mine_network_patterns
from database.db_manager import DatabaseManager
from models.model_evaluation import evaluate_against_labels
from models.model_training import ModelTrainingPipeline
from reports.report_generator import ReportGenerator


def _seed_controlled_dataset(db: DatabaseManager) -> None:
    """Populate realistic baseline traffic plus a controlled outbound spike anomaly."""
    rng = np.random.default_rng(42)
    base_time = datetime.now(timezone.utc) - timedelta(hours=3)

    for i in range(35):
        ts = (base_time + timedelta(minutes=i * 4)).isoformat()
        is_spike = i == 33

        chrome_recv = int(rng.integers(12_000, 25_000))
        chrome_sent = int(rng.integers(2_000, 4_500))
        vscode_recv = int(rng.integers(4_000, 9_000))
        vscode_sent = int(850_000 if is_spike else rng.integers(1_000, 2_500))
        vscode_conns = 35 if is_spike else 3
        vscode_ips = 18 if is_spike else 2
        remote_ip = "203.0.113.99" if is_spike else "13.107.42.14"

        total_recv = chrome_recv + vscode_recv
        total_sent = chrome_sent + vscode_sent

        db.insert_traffic_snapshot(
            {
                "timestamp": ts,
                "bytes_sent_delta": total_sent,
                "bytes_recv_delta": total_recv,
                "download_bps": (total_recv * 8.0) / 4.0,
                "upload_bps": (total_sent * 8.0) / 4.0,
                "packets_sent_delta": 500 if is_spike else 30,
                "packets_recv_delta": 60,
                "active_connections": vscode_conns + 5,
                "active_apps": 2,
                "primary_interface": "Wi-Fi",
            }
        )
        db.insert_app_usage(
            [
                {
                    "timestamp": ts,
                    "pid": 1111,
                    "app_name": "Google Chrome",
                    "bytes_sent": chrome_sent,
                    "bytes_recv": chrome_recv,
                    "active_connections": 5,
                    "unique_remote_ips": 3,
                },
                {
                    "timestamp": ts,
                    "pid": 2222,
                    "app_name": "Visual Studio Code",
                    "bytes_sent": vscode_sent,
                    "bytes_recv": vscode_recv,
                    "active_connections": vscode_conns,
                    "unique_remote_ips": vscode_ips,
                },
            ]
        )
        db.insert_connections(
            [
                {
                    "timestamp": ts,
                    "pid": 1111,
                    "app_name": "Google Chrome",
                    "protocol": "TCP",
                    "local_ip": "192.168.1.5",
                    "local_port": 51000 + i,
                    "remote_ip": "142.250.189.46",
                    "remote_port": 443,
                    "status": "ESTABLISHED",
                    "is_external": True,
                },
                {
                    "timestamp": ts,
                    "pid": 2222,
                    "app_name": "Visual Studio Code",
                    "protocol": "TCP",
                    "local_ip": "192.168.1.5",
                    "local_port": 52000 + i,
                    "remote_ip": remote_ip,
                    "remote_port": 8443 if is_spike else 443,
                    "status": "ESTABLISHED",
                    "is_external": True,
                },
            ]
        )


def test_end_to_end_analytics_ml_alerts_and_reports(tmp_path):
    db = DatabaseManager(db_path=tmp_path / "ml_test.db")
    _seed_controlled_dataset(db)

    traffic_df = db.get_traffic_snapshots(hours=24)
    app_df = db.get_app_usage(hours=24)
    conn_df = db.get_connections(hours=24)

    ranked = rank_applications(app_df, top_n=5)
    assert len(ranked) == 2
    assert set(ranked["app_name"]) == {"Google Chrome", "Visual Studio Code"}

    hist_series = build_historical_series(traffic_df, window_label="Last 24 Hours")
    assert not hist_series.empty

    patterns = mine_network_patterns(traffic_df, app_df, conn_df)
    assert len(patterns["peak_hours"]) >= 1
    assert not patterns["repeated_destinations"].empty

    pipeline = ModelTrainingPipeline(db)
    train_res = pipeline.train_from_database(hours=24, save_artifacts=False)
    assert train_res["trained"] is True
    assert train_res["sample_count"] == 70

    meta = train_res["meta"]
    scored = train_res["scored"]
    vscode_spike = scored.loc[meta["bytes_sent"] > 500_000]
    assert len(vscode_spike) == 1
    assert bool(vscode_spike.iloc[0]["is_anomalous"]) is True
    assert float(vscode_spike.iloc[0]["anomaly_score"]) >= 0.50

    y_true = (meta["bytes_sent"] > 500_000).astype(int).tolist()
    eval_metrics = evaluate_against_labels(y_true, scored["anomaly_score"].tolist(), threshold=0.50)
    assert eval_metrics["recall"] == 1.0

    alert_gen = AlertGenerator(db, cooldown_minutes=5)
    scan_res = alert_gen.evaluate_and_persist(hours=24, score_threshold=0.45)
    assert scan_res["anomalies_detected"] >= 1
    assert scan_res["alerts_created"] >= 1

    alerts = db.get_alerts(hours=24)
    assert not alerts.empty
    assert any("Visual Studio Code" in str(a) for a in alerts["app_name"])

    report_gen = ReportGenerator(db)
    md = report_gen.generate_markdown_report(window_label="Last 24 Hours")
    assert "Network Intelligence Report" in md
    assert "Visual Studio Code" in md
    js = report_gen.generate_json_report(window_label="Last 24 Hours")
    assert '"window_label": "Last 24 Hours"' in js
