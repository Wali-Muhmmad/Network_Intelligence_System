"""Application and process-level network attribution on Windows."""

from collections import defaultdict
import math
from typing import Any, Dict, List, Optional, Tuple

import psutil

from database.db_manager import utc_now_iso

FRIENDLY_APP_NAMES: Dict[str, str] = {
    "chrome.exe": "Google Chrome",
    "msedge.exe": "Microsoft Edge",
    "firefox.exe": "Mozilla Firefox",
    "code.exe": "Visual Studio Code",
    "whatsapp.exe": "WhatsApp",
    "whatsapp.root.exe": "WhatsApp",
    "teams.exe": "Microsoft Teams",
    "ms-teams.exe": "Microsoft Teams",
    "slack.exe": "Slack",
    "discord.exe": "Discord",
    "spotify.exe": "Spotify",
    "onedrive.exe": "OneDrive",
    "dropbox.exe": "Dropbox",
    "svchost.exe": "Windows Services Host",
    "wuauclt.exe": "Windows Update",
    "usoclient.exe": "Windows Update",
    "python.exe": "Python",
    "pythonw.exe": "Python",
    "curl.exe": "cURL",
    "ssh.exe": "OpenSSH",
    "zoom.exe": "Zoom",
}


def normalize_app_name(raw_name: Optional[str], pid: Optional[int] = None) -> str:
    """Convert raw executable names to readable application labels."""
    if not raw_name:
        return "System" if pid in (0, 4) else (f"PID-{pid}" if pid else "System")
    cleaned = raw_name.strip()
    mapped = FRIENDLY_APP_NAMES.get(cleaned.lower())
    if mapped:
        return mapped
    if cleaned.lower().endswith(".exe"):
        return cleaned[:-4]
    return cleaned


class ProcessMonitor:
    """Tracks network-active processes and attributes traffic deltas."""

    def __init__(self) -> None:
        self._proc_meta_cache: Dict[int, Tuple[str, Optional[str]]] = {}
        self._prev_io_other: Dict[int, int] = {}

    def resolve_pid(self, pid: Optional[int]) -> str:
        """Resolve a PID to a friendly application name."""
        app_name, _ = self.resolve_pid_details(pid)
        return app_name

    def resolve_pid_details(self, pid: Optional[int]) -> Tuple[str, Optional[str]]:
        """Resolve a PID to (friendly_app_name, exe_path)."""
        if pid is None or pid <= 0:
            return ("System Idle / Kernel", None)
        if pid == 4:
            return ("Windows System", None)

        if pid in self._proc_meta_cache:
            return self._proc_meta_cache[pid]

        try:
            proc = psutil.Process(pid)
            raw_name = proc.name()
            try:
                exe_path = proc.exe()
            except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                exe_path = None
            friendly = normalize_app_name(raw_name, pid)
            self._proc_meta_cache[pid] = (friendly, exe_path)
            return friendly, exe_path
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            return (f"Exited-PID-{pid}", None)
        except (psutil.AccessDenied, OSError):
            return (f"Protected-PID-{pid}", None)

    def _get_io_activity_delta(self, pid: int) -> int:
        """Estimate non-disk I/O activity delta for weight refinement on Windows."""
        if pid <= 4:
            return 0
        try:
            io = psutil.Process(pid).io_counters()
            other_bytes = int(getattr(io, "other_bytes", 0))
            prev = self._prev_io_other.get(pid)
            self._prev_io_other[pid] = other_bytes
            if prev is None:
                return 0
            return max(0, other_bytes - prev)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, AttributeError, OSError):
            return 0

    def prune_cache(self, active_pids: set) -> None:
        """Evict exited PIDs from internal caches."""
        stale = [p for p in self._proc_meta_cache if p not in active_pids]
        for p in stale:
            self._proc_meta_cache.pop(p, None)
            self._prev_io_other.pop(p, None)

    def sample(
        self,
        connections: List[Dict[str, Any]],
        bytes_sent_delta: int,
        bytes_recv_delta: int,
        timestamp: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Attribute interval traffic across active network-enabled processes."""
        ts = timestamp or utc_now_iso()
        by_pid: Dict[int, Dict[str, Any]] = {}

        for conn in connections:
            pid = conn.get("pid")
            pid_key = int(pid) if pid is not None else 0
            if pid_key not in by_pid:
                app_name, exe_path = self.resolve_pid_details(pid_key)
                by_pid[pid_key] = {
                    "pid": pid_key,
                    "app_name": app_name,
                    "exe_path": exe_path,
                    "active_connections": 0,
                    "established_external": 0,
                    "remote_ips": set(),
                }
            entry = by_pid[pid_key]
            entry["active_connections"] += 1
            if conn.get("remote_ip"):
                entry["remote_ips"].add(conn["remote_ip"])
            if conn.get("status") == "ESTABLISHED" and conn.get("is_external"):
                entry["established_external"] += 1

        if not by_pid:
            return []

        self.prune_cache(set(by_pid.keys()))

        # Compute activity weights so external established sockets & IO bursts carry higher weight
        weights: Dict[int, float] = {}
        for pid_key, entry in by_pid.items():
            io_delta = self._get_io_activity_delta(pid_key)
            base_weight = (
                entry["established_external"] * 3.0
                + entry["active_connections"] * 1.0
                + math.log1p(io_delta) * 0.5
            )
            # Only attribute traffic to sockets that have a remote endpoint or active state
            if entry["remote_ips"] or entry["active_connections"] > 0:
                weights[pid_key] = max(0.1, base_weight)

        total_weight = sum(weights.values()) or 1.0

        # Allocate integer byte deltas while preserving total interval volume
        app_records: List[Dict[str, Any]] = []
        allocated_sent = 0
        allocated_recv = 0
        pids_sorted = sorted(by_pid.keys(), key=lambda p: weights.get(p, 0.0), reverse=True)

        for idx, pid_key in enumerate(pids_sorted):
            entry = by_pid[pid_key]
            share = weights.get(pid_key, 0.0) / total_weight
            if idx == len(pids_sorted) - 1:
                p_sent = max(0, bytes_sent_delta - allocated_sent)
                p_recv = max(0, bytes_recv_delta - allocated_recv)
            else:
                p_sent = int(round(bytes_sent_delta * share))
                p_recv = int(round(bytes_recv_delta * share))
                p_sent = min(p_sent, max(0, bytes_sent_delta - allocated_sent))
                p_recv = min(p_recv, max(0, bytes_recv_delta - allocated_recv))
                allocated_sent += p_sent
                allocated_recv += p_recv

            app_records.append(
                {
                    "timestamp": ts,
                    "pid": pid_key,
                    "app_name": entry["app_name"],
                    "exe_path": entry["exe_path"],
                    "bytes_sent": p_sent,
                    "bytes_recv": p_recv,
                    "total_bytes": p_sent + p_recv,
                    "active_connections": entry["active_connections"],
                    "unique_remote_ips": len(entry["remote_ips"]),
                    "attribution_method": "connection_weighted",
                }
            )

        # Aggregate duplicate PIDs only if needed (already keyed by pid_key)
        return app_records
