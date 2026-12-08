"""Tests for SQLite database schema and DatabaseManager operations."""

from datetime import datetime, timedelta, timezone

from database.db_manager import DatabaseManager


def test_database_roundtrip_and_queries(tmp_path):
    db_file = tmp_path / "test_net.db"
    db = DatabaseManager(db_path=db_file)
    now = datetime.now(timezone.utc)
    ts1 = (now - timedelta(minutes=10)).isoformat()
    ts2 = (now - timedelta(minutes=2)).isoformat()

    db.insert_traffic_snapshot(
        {
            "timestamp": ts1,
            "bytes_sent_delta": 1000,
            "bytes_recv_delta": 5000,
            "download_bps": 20000.0,
            "upload_bps": 4000.0,
            "packets_sent_delta": 10,
            "packets_recv_delta": 25,
            "active_connections": 4,
            "active_apps": 2,
            "primary_interface": "Wi-Fi",
            "total_bytes_sent": 1000,
            "total_bytes_recv": 5000,
        }
    )
    db.insert_traffic_snapshot(
        {
            "timestamp": ts2,
            "bytes_sent_delta": 2000,
            "bytes_recv_delta": 15000,
            "download_bps": 60000.0,
            "upload_bps": 8000.0,
            "packets_sent_delta": 15,
            "packets_recv_delta": 50,
            "active_connections": 6,
            "active_apps": 3,
            "primary_interface": "Wi-Fi",
            "total_bytes_sent": 3000,
            "total_bytes_recv": 20000,
        }
    )

    db.insert_app_usage(
        [
            {
                "timestamp": ts1,
                "pid": 1234,
                "app_name": "Google Chrome",
                "bytes_sent": 1000,
                "bytes_recv": 5000,
                "active_connections": 4,
                "unique_remote_ips": 2,
            }
        ]
    )
    db.insert_connections(
        [
            {
                "timestamp": ts1,
                "pid": 1234,
                "app_name": "Google Chrome",
                "protocol": "TCP",
                "local_ip": "192.168.1.5",
                "local_port": 55000,
                "remote_ip": "142.250.189.46",
                "remote_port": 443,
                "status": "ESTABLISHED",
                "is_external": True,
            },
            {
                "timestamp": ts2,
                "pid": 1234,
                "app_name": "Google Chrome",
                "protocol": "UDP",
                "local_ip": "192.168.1.5",
                "local_port": 55001,
                "remote_ip": "8.8.8.8",
                "remote_port": 443,
                "status": "NONE",
                "is_external": True,
            },
        ]
    )

    alert_id = db.insert_alert(
        {
            "timestamp": ts2,
            "severity": "HIGH",
            "title": "Unusual Outbound Network Traffic",
            "app_name": "Google Chrome",
            "pid": 1234,
            "remote_ip": "8.8.8.8",
            "port": 443,
            "protocol": "UDP",
            "anomaly_score": 0.82,
            "observed_behavior": "Spike detected",
            "explanation": "Explanation text",
        }
    )

    summary = db.get_summary_counts()
    assert summary["snapshots"] == 2
    assert summary["total_recv"] == 20000
    assert summary["total_sent"] == 3000
    assert summary["monitored_apps"] == 1
    assert summary["unacknowledged_alerts"] == 1

    known = db.get_known_remote_ips("Google Chrome", before_timestamp=ts2)
    assert known == {"142.250.189.46"}

    latest_conns = db.get_connections(latest_only=True)
    assert len(latest_conns) == 1
    assert latest_conns.iloc[0]["remote_ip"] == "8.8.8.8"

    db.acknowledge_alert(alert_id)
    assert db.get_summary_counts()["unacknowledged_alerts"] == 0


def test_prune_old_records(tmp_path):
    db = DatabaseManager(db_path=tmp_path / "prune.db")
    old_ts = (datetime.now(timezone.utc) - timedelta(days=120)).isoformat()
    new_ts = datetime.now(timezone.utc).isoformat()

    db.insert_traffic_snapshot({"timestamp": old_ts, "bytes_recv_delta": 100})
    db.insert_traffic_snapshot({"timestamp": new_ts, "bytes_recv_delta": 200})

    deleted = db.prune_old_records(retention_days=90)
    assert deleted == 1
    df = db.get_traffic_snapshots()
    assert len(df) == 1
    assert int(df.iloc[0]["bytes_recv_delta"]) == 200
