"""Thread-safe SQLite database manager for storing and querying network records."""

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sqlite3
import threading
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple, Union

import pandas as pd

from config.settings import DB_PATH, RETENTION_DAYS
from database.schema import SCHEMA_STATEMENTS


def utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def cutoff_iso(hours: Optional[int]) -> Optional[str]:
    """Return an ISO-8601 UTC cutoff timestamp `hours` in the past."""
    if hours is None or hours <= 0:
        return None
    return (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()


class DatabaseManager:
    """Manages SQLite persistence, queries, and retention for monitoring data."""

    def __init__(self, db_path: Optional[Union[str, Path]] = None) -> None:
        resolved = db_path or os.environ.get("NET_INTEL_DB_PATH") or DB_PATH
        self.db_path = Path(resolved)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.initialize()

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        """Yield a configured SQLite connection with WAL mode enabled."""
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=30.0,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def initialize(self) -> None:
        """Create tables and indexes if they do not already exist."""
        with self._lock, self._connection() as conn:
            for stmt in SCHEMA_STATEMENTS:
                conn.execute(stmt)

    # ------------------------------------------------------------------
    # Inserts
    # ------------------------------------------------------------------

    def insert_traffic_snapshot(self, snapshot: Dict[str, Any]) -> int:
        """Insert a single system-wide traffic snapshot and return its row ID."""
        query = """
            INSERT INTO traffic_snapshots (
                timestamp, bytes_sent_delta, bytes_recv_delta,
                download_bps, upload_bps, packets_sent_delta,
                packets_recv_delta, active_connections, active_apps,
                primary_interface, total_bytes_sent, total_bytes_recv
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """
        params = (
            snapshot.get("timestamp", utc_now_iso()),
            int(snapshot.get("bytes_sent_delta", 0)),
            int(snapshot.get("bytes_recv_delta", 0)),
            float(snapshot.get("download_bps", 0.0)),
            float(snapshot.get("upload_bps", 0.0)),
            int(snapshot.get("packets_sent_delta", 0)),
            int(snapshot.get("packets_recv_delta", 0)),
            int(snapshot.get("active_connections", 0)),
            int(snapshot.get("active_apps", 0)),
            snapshot.get("primary_interface"),
            int(snapshot.get("total_bytes_sent", 0)),
            int(snapshot.get("total_bytes_recv", 0)),
        )
        with self._lock, self._connection() as conn:
            cur = conn.execute(query, params)
            return int(cur.lastrowid)

    def insert_interface_stats(self, records: Sequence[Dict[str, Any]]) -> int:
        """Batch-insert per-interface statistics."""
        if not records:
            return 0
        query = """
            INSERT INTO interface_stats (
                timestamp, interface_name, is_up, speed_mbps,
                bytes_sent_delta, bytes_recv_delta,
                packets_sent_delta, packets_recv_delta, errin, errout
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """
        rows = [
            (
                r.get("timestamp", utc_now_iso()),
                str(r["interface_name"]),
                int(bool(r.get("is_up", True))),
                float(r.get("speed_mbps", 0.0)),
                int(r.get("bytes_sent_delta", 0)),
                int(r.get("bytes_recv_delta", 0)),
                int(r.get("packets_sent_delta", 0)),
                int(r.get("packets_recv_delta", 0)),
                int(r.get("errin", 0)),
                int(r.get("errout", 0)),
            )
            for r in records
        ]
        with self._lock, self._connection() as conn:
            conn.executemany(query, rows)
            return len(rows)

    def insert_app_usage(self, records: Sequence[Dict[str, Any]]) -> int:
        """Batch-insert application-wise usage records."""
        if not records:
            return 0
        query = """
            INSERT INTO app_usage (
                timestamp, pid, app_name, exe_path, bytes_sent, bytes_recv,
                total_bytes, active_connections, unique_remote_ips, attribution_method
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """
        rows = [
            (
                r.get("timestamp", utc_now_iso()),
                int(r.get("pid", 0)),
                str(r.get("app_name", "unknown")),
                r.get("exe_path"),
                int(r.get("bytes_sent", 0)),
                int(r.get("bytes_recv", 0)),
                int(r.get("total_bytes", int(r.get("bytes_sent", 0)) + int(r.get("bytes_recv", 0)))),
                int(r.get("active_connections", 0)),
                int(r.get("unique_remote_ips", 0)),
                str(r.get("attribution_method", "connection_weighted")),
            )
            for r in records
        ]
        with self._lock, self._connection() as conn:
            conn.executemany(query, rows)
            return len(rows)

    def insert_connections(self, records: Sequence[Dict[str, Any]]) -> int:
        """Batch-insert observed network connections."""
        if not records:
            return 0
        query = """
            INSERT INTO connections (
                timestamp, pid, app_name, protocol, local_ip, local_port,
                remote_ip, remote_port, status, is_external
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """
        rows = [
            (
                r.get("timestamp", utc_now_iso()),
                r.get("pid"),
                str(r.get("app_name", "unknown")),
                str(r.get("protocol", "TCP")),
                str(r.get("local_ip", "")),
                int(r.get("local_port", 0)),
                r.get("remote_ip"),
                r.get("remote_port"),
                str(r.get("status", "UNKNOWN")),
                int(bool(r.get("is_external", False))),
            )
            for r in records
        ]
        with self._lock, self._connection() as conn:
            conn.executemany(query, rows)
            return len(rows)

    def insert_anomaly(self, record: Dict[str, Any]) -> int:
        """Insert a detected anomaly record and return its row ID."""
        query = """
            INSERT INTO anomalies (
                timestamp, app_name, pid, remote_ip, remote_port, protocol,
                anomaly_score, severity, model_name, cluster_id,
                feature_snapshot_json, explanation_json, is_anomalous
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """
        features = record.get("feature_snapshot_json")
        if isinstance(features, dict):
            features = json.dumps(features)
        explanation = record.get("explanation_json")
        if isinstance(explanation, dict):
            explanation = json.dumps(explanation)

        params = (
            record.get("timestamp", utc_now_iso()),
            str(record.get("app_name", "unknown")),
            record.get("pid"),
            record.get("remote_ip"),
            record.get("remote_port"),
            record.get("protocol"),
            float(record.get("anomaly_score", 0.0)),
            str(record.get("severity", "LOW")),
            str(record.get("model_name", "IsolationForest")),
            record.get("cluster_id"),
            features,
            explanation,
            int(bool(record.get("is_anomalous", True))),
        )
        with self._lock, self._connection() as conn:
            cur = conn.execute(query, params)
            return int(cur.lastrowid)

    def insert_alert(self, alert: Dict[str, Any]) -> int:
        """Insert a security alert and return its row ID."""
        query = """
            INSERT INTO alerts (
                timestamp, severity, title, app_name, pid, remote_ip, port,
                protocol, anomaly_score, observed_behavior, explanation,
                evidence_json, acknowledged, anomaly_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """
        evidence = alert.get("evidence_json")
        if isinstance(evidence, (dict, list)):
            evidence = json.dumps(evidence)

        params = (
            alert.get("timestamp", utc_now_iso()),
            str(alert.get("severity", "MEDIUM")),
            str(alert.get("title", "Unusual Network Activity")),
            str(alert.get("app_name", "unknown")),
            alert.get("pid"),
            alert.get("remote_ip"),
            alert.get("port"),
            alert.get("protocol"),
            float(alert.get("anomaly_score", 0.0)),
            str(alert.get("observed_behavior", "")),
            str(alert.get("explanation", "")),
            evidence,
            int(bool(alert.get("acknowledged", False))),
            alert.get("anomaly_id"),
        )
        with self._lock, self._connection() as conn:
            cur = conn.execute(query, params)
            return int(cur.lastrowid)

    # ------------------------------------------------------------------
    # Queries
    # ------------------------------------------------------------------

    def _query_df(
        self,
        table: str,
        hours: Optional[int] = None,
        limit: Optional[int] = None,
        extra_where: str = "",
        params: Tuple[Any, ...] = (),
        order_desc: bool = False,
    ) -> pd.DataFrame:
        """Shared parameterized DataFrame loader for time-filtered tables."""
        clauses: List[str] = []
        query_params: List[Any] = []
        cutoff = cutoff_iso(hours)
        if cutoff is not None:
            clauses.append("timestamp >= ?")
            query_params.append(cutoff)
        if extra_where:
            clauses.append(extra_where)
            query_params.extend(params)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        direction = "DESC" if order_desc else "ASC"
        limit_sql = f"LIMIT {int(limit)}" if limit else ""
        sql = f"SELECT * FROM {table} {where_sql} ORDER BY timestamp {direction} {limit_sql}"

        with self._lock, self._connection() as conn:
            df = pd.read_sql_query(sql, conn, params=query_params)
        if not df.empty and "timestamp" in df.columns:
            df["timestamp_dt"] = pd.to_datetime(df["timestamp"], utc=True, errors="coerce")
        return df

    def get_traffic_snapshots(
        self,
        hours: Optional[int] = None,
        limit: Optional[int] = None,
        order_desc: bool = False,
    ) -> pd.DataFrame:
        """Fetch system-wide traffic snapshots for the requested time window."""
        return self._query_df("traffic_snapshots", hours=hours, limit=limit, order_desc=order_desc)

    def get_interface_stats(
        self,
        hours: Optional[int] = None,
        limit: Optional[int] = None,
    ) -> pd.DataFrame:
        """Fetch per-interface traffic records."""
        return self._query_df("interface_stats", hours=hours, limit=limit)

    def get_app_usage(
        self,
        hours: Optional[int] = None,
        app_name: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> pd.DataFrame:
        """Fetch application-wise traffic records."""
        if app_name:
            return self._query_df(
                "app_usage",
                hours=hours,
                limit=limit,
                extra_where="app_name = ?",
                params=(app_name,),
            )
        return self._query_df("app_usage", hours=hours, limit=limit)

    def get_connections(
        self,
        hours: Optional[int] = None,
        latest_only: bool = False,
        limit: Optional[int] = 1000,
    ) -> pd.DataFrame:
        """Fetch recorded network connections, or only the latest snapshot batch."""
        if latest_only:
            with self._lock, self._connection() as conn:
                row = conn.execute("SELECT MAX(timestamp) AS max_ts FROM connections").fetchone()
                if not row or not row["max_ts"]:
                    return pd.DataFrame()
                df = pd.read_sql_query(
                    "SELECT * FROM connections WHERE timestamp = ? ORDER BY app_name ASC",
                    conn,
                    params=(row["max_ts"],),
                )
            if not df.empty:
                df["timestamp_dt"] = pd.to_datetime(df["timestamp"], utc=True, errors="coerce")
            return df
        return self._query_df("connections", hours=hours, limit=limit, order_desc=True)

    def get_anomalies(
        self,
        hours: Optional[int] = None,
        limit: Optional[int] = 500,
    ) -> pd.DataFrame:
        """Fetch detected anomalies ordered newest first."""
        return self._query_df("anomalies", hours=hours, limit=limit, order_desc=True)

    def get_alerts(
        self,
        hours: Optional[int] = None,
        unacknowledged_only: bool = False,
        limit: Optional[int] = 500,
    ) -> pd.DataFrame:
        """Fetch security alerts ordered newest first."""
        extra = "acknowledged = 0" if unacknowledged_only else ""
        return self._query_df("alerts", hours=hours, limit=limit, extra_where=extra, order_desc=True)

    def acknowledge_alert(self, alert_id: int) -> None:
        """Mark an alert as acknowledged."""
        with self._lock, self._connection() as conn:
            conn.execute("UPDATE alerts SET acknowledged = 1 WHERE id = ?", (int(alert_id),))

    def get_known_remote_ips(self, app_name: str, before_timestamp: Optional[str] = None) -> set:
        """Return previously observed remote IPs for an application."""
        sql = "SELECT DISTINCT remote_ip FROM connections WHERE app_name = ? AND remote_ip IS NOT NULL"
        params: List[Any] = [app_name]
        if before_timestamp:
            sql += " AND timestamp < ?"
            params.append(before_timestamp)
        with self._lock, self._connection() as conn:
            rows = conn.execute(sql, params).fetchall()
        return {r["remote_ip"] for r in rows if r["remote_ip"]}

    def get_summary_counts(self) -> Dict[str, Any]:
        """Return row counts and cumulative byte totals stored in the database."""
        with self._lock, self._connection() as conn:
            totals = conn.execute(
                """
                SELECT
                    COUNT(*) AS snapshots,
                    COALESCE(SUM(bytes_recv_delta), 0) AS total_recv,
                    COALESCE(SUM(bytes_sent_delta), 0) AS total_sent,
                    MIN(timestamp) AS first_ts,
                    MAX(timestamp) AS last_ts
                FROM traffic_snapshots
                """
            ).fetchone()
            apps = conn.execute("SELECT COUNT(DISTINCT app_name) AS cnt FROM app_usage").fetchone()
            anomalies = conn.execute("SELECT COUNT(*) AS cnt FROM anomalies").fetchone()
            alerts = conn.execute("SELECT COUNT(*) AS cnt FROM alerts").fetchone()
            unack = conn.execute("SELECT COUNT(*) AS cnt FROM alerts WHERE acknowledged = 0").fetchone()
        return {
            "snapshots": int(totals["snapshots"]),
            "total_recv": int(totals["total_recv"]),
            "total_sent": int(totals["total_sent"]),
            "first_timestamp": totals["first_ts"],
            "last_timestamp": totals["last_ts"],
            "monitored_apps": int(apps["cnt"]),
            "total_anomalies": int(anomalies["cnt"]),
            "total_alerts": int(alerts["cnt"]),
            "unacknowledged_alerts": int(unack["cnt"]),
        }

    def prune_old_records(self, retention_days: int = RETENTION_DAYS) -> int:
        """Delete records older than `retention_days` across time-series tables."""
        cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days)).isoformat()
        tables = (
            "traffic_snapshots",
            "interface_stats",
            "app_usage",
            "connections",
            "anomalies",
            "alerts",
        )
        deleted = 0
        with self._lock, self._connection() as conn:
            for table in tables:
                cur = conn.execute(f"DELETE FROM {table} WHERE timestamp < ?", (cutoff,))
                deleted += cur.rowcount
        return deleted
