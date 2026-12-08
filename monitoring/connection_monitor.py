"""Active network connection monitoring using psutil."""

import ipaddress
import socket
from typing import Any, Callable, Dict, List, Optional

import psutil

from config.settings import MAX_CONNECTION_ROWS_PER_SNAPSHOT
from database.db_manager import utc_now_iso


def is_external_ip(ip_str: Optional[str]) -> bool:
    """Return True if `ip_str` is a routable public IP address."""
    if not ip_str:
        return False
    # Strip IPv6 zone ID if present (e.g. fe80::1%12)
    clean_ip = ip_str.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(clean_ip)
    except ValueError:
        return False
    return not (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_unspecified
        or addr.is_reserved
    )


class ConnectionMonitor:
    """Inspects active TCP and UDP socket connections on the host."""

    @staticmethod
    def _protocol_name(sock_type: int) -> str:
        if sock_type == socket.SOCK_STREAM:
            return "TCP"
        if sock_type == socket.SOCK_DGRAM:
            return "UDP"
        return "OTHER"

    def sample(
        self,
        pid_resolver: Optional[Callable[[Optional[int]], str]] = None,
        timestamp: Optional[str] = None,
        max_rows: int = MAX_CONNECTION_ROWS_PER_SNAPSHOT,
    ) -> List[Dict[str, Any]]:
        """Collect current INET connections enriched with process names."""
        ts = timestamp or utc_now_iso()
        try:
            raw_conns = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, PermissionError, OSError):
            raw_conns = []

        records: List[Dict[str, Any]] = []
        for conn in raw_conns:
            laddr_ip = conn.laddr.ip if conn.laddr else ""
            laddr_port = int(conn.laddr.port) if conn.laddr else 0
            raddr_ip = conn.raddr.ip if conn.raddr else None
            raddr_port = int(conn.raddr.port) if conn.raddr else None
            pid = conn.pid
            app_name = pid_resolver(pid) if pid_resolver else (f"PID {pid}" if pid else "System")

            records.append(
                {
                    "timestamp": ts,
                    "pid": pid,
                    "app_name": app_name,
                    "protocol": self._protocol_name(conn.type),
                    "local_ip": laddr_ip,
                    "local_port": laddr_port,
                    "remote_ip": raddr_ip,
                    "remote_port": raddr_port,
                    "status": str(conn.status or "NONE"),
                    "is_external": is_external_ip(raddr_ip),
                }
            )

        # Prioritize active/external connections before LISTEN/idle sockets if capped
        records.sort(
            key=lambda r: (
                0 if r["is_external"] else 1,
                0 if r["status"] == "ESTABLISHED" else 1,
                r["app_name"],
            )
        )
        return records[:max_rows]
