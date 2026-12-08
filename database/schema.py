"""SQLite database schema definitions for Network Intelligence System."""

from typing import List

SCHEMA_STATEMENTS: List[str] = [
    """
    CREATE TABLE IF NOT EXISTS traffic_snapshots (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        bytes_sent_delta INTEGER NOT NULL DEFAULT 0,
        bytes_recv_delta INTEGER NOT NULL DEFAULT 0,
        download_bps REAL NOT NULL DEFAULT 0.0,
        upload_bps REAL NOT NULL DEFAULT 0.0,
        packets_sent_delta INTEGER NOT NULL DEFAULT 0,
        packets_recv_delta INTEGER NOT NULL DEFAULT 0,
        active_connections INTEGER NOT NULL DEFAULT 0,
        active_apps INTEGER NOT NULL DEFAULT 0,
        primary_interface TEXT,
        total_bytes_sent INTEGER NOT NULL DEFAULT 0,
        total_bytes_recv INTEGER NOT NULL DEFAULT 0
    );
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_traffic_snapshots_ts
    ON traffic_snapshots (timestamp);
    """,
    """
    CREATE TABLE IF NOT EXISTS interface_stats (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        interface_name TEXT NOT NULL,
        is_up INTEGER NOT NULL DEFAULT 1,
        speed_mbps REAL NOT NULL DEFAULT 0.0,
        bytes_sent_delta INTEGER NOT NULL DEFAULT 0,
        bytes_recv_delta INTEGER NOT NULL DEFAULT 0,
        packets_sent_delta INTEGER NOT NULL DEFAULT 0,
        packets_recv_delta INTEGER NOT NULL DEFAULT 0,
        errin INTEGER NOT NULL DEFAULT 0,
        errout INTEGER NOT NULL DEFAULT 0
    );
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_interface_stats_ts
    ON interface_stats (timestamp, interface_name);
    """,
    """
    CREATE TABLE IF NOT EXISTS app_usage (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        pid INTEGER NOT NULL,
        app_name TEXT NOT NULL,
        exe_path TEXT,
        bytes_sent INTEGER NOT NULL DEFAULT 0,
        bytes_recv INTEGER NOT NULL DEFAULT 0,
        total_bytes INTEGER NOT NULL DEFAULT 0,
        active_connections INTEGER NOT NULL DEFAULT 0,
        unique_remote_ips INTEGER NOT NULL DEFAULT 0,
        attribution_method TEXT NOT NULL DEFAULT 'connection_weighted'
    );
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_app_usage_ts_app
    ON app_usage (timestamp, app_name);
    """,
    """
    CREATE TABLE IF NOT EXISTS connections (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        pid INTEGER,
        app_name TEXT NOT NULL,
        protocol TEXT NOT NULL,
        local_ip TEXT NOT NULL,
        local_port INTEGER NOT NULL,
        remote_ip TEXT,
        remote_port INTEGER,
        status TEXT NOT NULL,
        is_external INTEGER NOT NULL DEFAULT 0
    );
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_connections_ts_app
    ON connections (timestamp, app_name, remote_ip);
    """,
    """
    CREATE TABLE IF NOT EXISTS anomalies (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        app_name TEXT NOT NULL,
        pid INTEGER,
        remote_ip TEXT,
        remote_port INTEGER,
        protocol TEXT,
        anomaly_score REAL NOT NULL,
        severity TEXT NOT NULL,
        model_name TEXT NOT NULL,
        cluster_id INTEGER,
        feature_snapshot_json TEXT,
        explanation_json TEXT,
        is_anomalous INTEGER NOT NULL DEFAULT 1
    );
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_anomalies_ts_sev
    ON anomalies (timestamp, severity, app_name);
    """,
    """
    CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        severity TEXT NOT NULL,
        title TEXT NOT NULL,
        app_name TEXT NOT NULL,
        pid INTEGER,
        remote_ip TEXT,
        port INTEGER,
        protocol TEXT,
        anomaly_score REAL NOT NULL,
        observed_behavior TEXT NOT NULL,
        explanation TEXT NOT NULL,
        evidence_json TEXT,
        acknowledged INTEGER NOT NULL DEFAULT 0,
        anomaly_id INTEGER
    );
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_alerts_ts_ack
    ON alerts (timestamp, acknowledged, severity);
    """,
]
