"""Realistic demo dataset generator for cloud previews and offline testing."""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

import numpy as np

from alerts.alert_generator import AlertGenerator
from database.db_manager import DatabaseManager
from models.model_training import ModelTrainingPipeline

_DEMO_APPS: List[Dict[str, Any]] = [
    {"pid": 1111, "name": "Google Chrome", "recv": (35_000, 120_000), "sent": (6_000, 18_000), "conns": 8, "ips": 4, "remote": "142.250.189.46", "port": 443, "proto": "TCP"},
    {"pid": 2222, "name": "Visual Studio Code", "recv": (8_000, 24_000), "sent": (2_000, 7_500), "conns": 4, "ips": 2, "remote": "13.107.42.14", "port": 443, "proto": "TCP"},
    {"pid": 3333, "name": "Microsoft Teams", "recv": (20_000, 65_000), "sent": (15_000, 45_000), "conns": 6, "ips": 3, "remote": "52.113.194.132", "port": 3478, "proto": "UDP"},
    {"pid": 4444, "name": "Spotify", "recv": (18_000, 50_000), "sent": (1_500, 4_000), "conns": 3, "ips": 2, "remote": "35.186.224.25", "port": 443, "proto": "TCP"},
    {"pid": 5555, "name": "Windows Update", "recv": (5_000, 18_000), "sent": (800, 2_500), "conns": 2, "ips": 1, "remote": "20.190.159.0", "port": 443, "proto": "TCP"},
]


def load_demo_dataset(db: DatabaseManager, intervals: int = 48) -> Dict[str, Any]:
    """Populate realistic traffic, app usage, connections, ML models, and alerts."""
    rng = np.random.default_rng(42)
    base_time = datetime.now(timezone.utc) - timedelta(hours=12)
    cum_sent = 0
    cum_recv = 0

    for i in range(intervals):
        ts = (base_time + timedelta(minutes=i * 15)).isoformat()
        spike_outbound = i == intervals - 4
        spike_port_scan = i == intervals - 2

        app_rows: List[Dict[str, Any]] = []
        conn_rows: List[Dict[str, Any]] = []
        total_sent = 0
        total_recv = 0
        total_conns = 0

        for idx, app in enumerate(_DEMO_APPS):
            recv_b = int(rng.integers(*app["recv"]))
            sent_b = int(rng.integers(*app["sent"]))
            conns = app["conns"]
            uniq_ips = app["ips"]
            remote_ip = app["remote"]
            remote_port = app["port"]

            if spike_outbound and app["name"] == "Visual Studio Code":
                sent_b = 1_450_000
                conns = 38
                uniq_ips = 19
                remote_ip = "203.0.113.99"
                remote_port = 8443
            elif spike_port_scan and app["name"] == "Google Chrome":
                recv_b = 2_200_000
                sent_b = 420_000
                conns = 52
                uniq_ips = 28
                remote_ip = "198.51.100.77"
                remote_port = 9001

            total_sent += sent_b
            total_recv += recv_b
            total_conns += conns

            app_rows.append(
                {
                    "timestamp": ts,
                    "pid": app["pid"],
                    "app_name": app["name"],
                    "bytes_sent": sent_b,
                    "bytes_recv": recv_b,
                    "active_connections": conns,
                    "unique_remote_ips": uniq_ips,
                    "attribution_method": "demo_simulation",
                }
            )
            conn_rows.append(
                {
                    "timestamp": ts,
                    "pid": app["pid"],
                    "app_name": app["name"],
                    "protocol": app["proto"],
                    "local_ip": "192.168.1.15",
                    "local_port": 51000 + i * 10 + idx,
                    "remote_ip": remote_ip,
                    "remote_port": remote_port,
                    "status": "ESTABLISHED" if app["proto"] == "TCP" else "NONE",
                    "is_external": True,
                }
            )

        cum_sent += total_sent
        cum_recv += total_recv
        db.insert_traffic_snapshot(
            {
                "timestamp": ts,
                "bytes_sent_delta": total_sent,
                "bytes_recv_delta": total_recv,
                "download_bps": round((total_recv * 8.0) / 4.0, 2),
                "upload_bps": round((total_sent * 8.0) / 4.0, 2),
                "packets_sent_delta": max(20, total_sent // 450),
                "packets_recv_delta": max(30, total_recv // 600),
                "active_connections": total_conns,
                "active_apps": len(app_rows),
                "primary_interface": "Wi-Fi",
                "total_bytes_sent": cum_sent,
                "total_bytes_recv": cum_recv,
            }
        )
        db.insert_interface_stats(
            [
                {
                    "timestamp": ts,
                    "interface_name": "Wi-Fi",
                    "is_up": True,
                    "speed_mbps": 300.0,
                    "bytes_sent_delta": total_sent,
                    "bytes_recv_delta": total_recv,
                    "packets_sent_delta": max(20, total_sent // 450),
                    "packets_recv_delta": max(30, total_recv // 600),
                    "errin": 0,
                    "errout": 0,
                }
            ]
        )
        db.insert_app_usage(app_rows)
        db.insert_connections(conn_rows)

    train_res = ModelTrainingPipeline(db).train_from_database(hours=24, save_artifacts=True)
    scan_res = AlertGenerator(db, cooldown_minutes=0).evaluate_and_persist(hours=24, score_threshold=0.45)

    return {
        "snapshots_added": intervals,
        "trained": train_res.get("trained", False),
        "anomalies_detected": scan_res.get("anomalies_detected", 0),
        "alerts_created": scan_res.get("alerts_created", 0),
    }
