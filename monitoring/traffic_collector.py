"""Orchestrates live network collection, persistence, and background polling."""

import argparse
import threading
import time
from typing import Any, Callable, Dict, Optional

from config.settings import DEFAULT_POLL_INTERVAL_SECONDS
from database.db_manager import DatabaseManager
from monitoring.connection_monitor import ConnectionMonitor
from monitoring.network_monitor import NetworkMonitor
from monitoring.process_monitor import ProcessMonitor


class TrafficCollector:
    """Coordinates monitors and persists snapshots into SQLite."""

    def __init__(
        self,
        db_manager: Optional[DatabaseManager] = None,
        on_snapshot_callback: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> None:
        self.db = db_manager or DatabaseManager()
        self.network_monitor = NetworkMonitor()
        self.connection_monitor = ConnectionMonitor()
        self.process_monitor = ProcessMonitor()
        self.on_snapshot_callback = on_snapshot_callback

    def collect_once(self) -> Dict[str, Any]:
        """Collect one complete network, connection, and app-usage snapshot."""
        system_summary, nic_records = self.network_monitor.sample()
        ts = system_summary["timestamp"]

        connections = self.connection_monitor.sample(
            pid_resolver=self.process_monitor.resolve_pid,
            timestamp=ts,
        )

        app_records = self.process_monitor.sample(
            connections=connections,
            bytes_sent_delta=system_summary["bytes_sent_delta"],
            bytes_recv_delta=system_summary["bytes_recv_delta"],
            timestamp=ts,
        )

        unique_apps = {r["app_name"] for r in app_records}
        snapshot_row = {
            **system_summary,
            "active_connections": len(connections),
            "active_apps": len(unique_apps),
        }

        self.db.insert_traffic_snapshot(snapshot_row)
        self.db.insert_interface_stats(nic_records)
        self.db.insert_app_usage(app_records)
        self.db.insert_connections(connections)

        result = {
            "snapshot": snapshot_row,
            "interfaces": nic_records,
            "apps": app_records,
            "connections": connections,
        }
        if self.on_snapshot_callback is not None:
            self.on_snapshot_callback(result)
        return result


class BackgroundCollector:
    """Daemon thread wrapper that polls TrafficCollector on an interval."""

    def __init__(
        self,
        collector: Optional[TrafficCollector] = None,
        poll_interval: float = DEFAULT_POLL_INTERVAL_SECONDS,
    ) -> None:
        self.collector = collector or TrafficCollector()
        self.poll_interval = max(0.5, float(poll_interval))
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()
        self.last_snapshot: Optional[Dict[str, Any]] = None
        self.last_error: Optional[str] = None
        self.cycles_completed: int = 0

    def is_running(self) -> bool:
        """Return True while the background collector thread is alive."""
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        """Start background polling if not already running."""
        with self._lock:
            if self.is_running():
                return
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._run_loop,
                name="NetworkTrafficCollector",
                daemon=True,
            )
            self._thread.start()

    def stop(self, timeout: float = 3.0) -> None:
        """Signal the background thread to stop and wait briefly."""
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=timeout)

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                snap = self.collector.collect_once()
                with self._lock:
                    self.last_snapshot = snap
                    self.last_error = None
                    self.cycles_completed += 1
            except Exception as exc:
                with self._lock:
                    self.last_error = str(exc)
            self._stop_event.wait(self.poll_interval)


def main() -> None:
    """CLI entry point for standalone background network monitoring."""
    parser = argparse.ArgumentParser(description="Run live Windows network traffic collector.")
    parser.add_argument(
        "--interval",
        type=float,
        default=DEFAULT_POLL_INTERVAL_SECONDS,
        help="Polling interval in seconds (default: 2.0).",
    )
    parser.add_argument(
        "--cycles",
        type=int,
        default=0,
        help="Optional fixed number of collection cycles before exiting (0 = run until Ctrl+C).",
    )
    args = parser.parse_args()

    collector = TrafficCollector()
    count = 0
    print(f"Starting network collector (interval={args.interval}s)...")
    try:
        while True:
            res = collector.collect_once()
            snap = res["snapshot"]
            count += 1
            print(
                f"[{snap['timestamp']}] down={snap['download_bps'] / 1000:.1f} kbps "
                f"up={snap['upload_bps'] / 1000:.1f} kbps "
                f"apps={snap['active_apps']} conns={snap['active_connections']}"
            )
            if args.cycles > 0 and count >= args.cycles:
                break
            time.sleep(max(0.5, args.interval))
    except KeyboardInterrupt:
        print("Network collector stopped.")


if __name__ == "__main__":
    main()
