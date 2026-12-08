"""System and per-interface network traffic monitoring using psutil."""

import time
from typing import Any, Dict, List, Optional, Tuple

import psutil

from database.db_manager import utc_now_iso

LOOPBACK_PREFIXES = ("loopback", "lo")


class NetworkMonitor:
    """Collects system-wide and per-interface network throughput and byte deltas."""

    def __init__(self) -> None:
        self._prev_nic_counters: Dict[str, Any] = {}
        self._prev_timestamp: Optional[float] = None
        # Prime initial counters so the first real poll produces meaningful deltas
        self._prime()

    def _prime(self) -> None:
        try:
            self._prev_nic_counters = psutil.net_io_counters(pernic=True) or {}
            self._prev_timestamp = time.monotonic()
        except Exception:
            self._prev_nic_counters = {}
            self._prev_timestamp = None

    @staticmethod
    def _is_loopback(name: str) -> bool:
        lowered = name.strip().lower()
        return lowered == "lo" or lowered.startswith("loopback")

    def sample(self) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
        """Take one network counter measurement and return system + per-NIC stats."""
        now_iso = utc_now_iso()
        now_mono = time.monotonic()

        try:
            curr_nic = psutil.net_io_counters(pernic=True) or {}
        except Exception:
            curr_nic = {}

        try:
            if_stats = psutil.net_if_stats() or {}
        except Exception:
            if_stats = {}

        elapsed = (
            max(0.1, now_mono - self._prev_timestamp)
            if self._prev_timestamp is not None
            else 1.0
        )

        nic_records: List[Dict[str, Any]] = []
        total_sent_delta = 0
        total_recv_delta = 0
        total_pkts_sent_delta = 0
        total_pkts_recv_delta = 0
        cum_bytes_sent = 0
        cum_bytes_recv = 0

        best_iface: Optional[str] = None
        best_iface_bytes = -1

        for iface_name, counters in curr_nic.items():
            prev = self._prev_nic_counters.get(iface_name)
            if prev is not None and self._prev_timestamp is not None:
                sent_delta = max(0, int(counters.bytes_sent - prev.bytes_sent))
                recv_delta = max(0, int(counters.bytes_recv - prev.bytes_recv))
                pkt_sent_delta = max(0, int(counters.packets_sent - prev.packets_sent))
                pkt_recv_delta = max(0, int(counters.packets_recv - prev.packets_recv))
            else:
                sent_delta = 0
                recv_delta = 0
                pkt_sent_delta = 0
                pkt_recv_delta = 0

            stat = if_stats.get(iface_name)
            is_up = bool(stat.isup) if stat is not None else True
            speed_mbps = float(stat.speed) if stat is not None else 0.0

            nic_records.append(
                {
                    "timestamp": now_iso,
                    "interface_name": iface_name,
                    "is_up": is_up,
                    "speed_mbps": speed_mbps,
                    "bytes_sent_delta": sent_delta,
                    "bytes_recv_delta": recv_delta,
                    "packets_sent_delta": pkt_sent_delta,
                    "packets_recv_delta": pkt_recv_delta,
                    "errin": int(getattr(counters, "errin", 0)),
                    "errout": int(getattr(counters, "errout", 0)),
                }
            )

            # Exclude loopback from laptop external traffic totals when non-loopback exists
            if not self._is_loopback(iface_name):
                total_sent_delta += sent_delta
                total_recv_delta += recv_delta
                total_pkts_sent_delta += pkt_sent_delta
                total_pkts_recv_delta += pkt_recv_delta
                cum_bytes_sent += int(counters.bytes_sent)
                cum_bytes_recv += int(counters.bytes_recv)

                activity = sent_delta + recv_delta
                if is_up and activity > best_iface_bytes:
                    best_iface_bytes = activity
                    best_iface = iface_name

        # Fallback if only loopback exists
        if best_iface is None and nic_records:
            best_iface = nic_records[0]["interface_name"]
            if total_sent_delta == 0 and total_recv_delta == 0:
                total_sent_delta = sum(r["bytes_sent_delta"] for r in nic_records)
                total_recv_delta = sum(r["bytes_recv_delta"] for r in nic_records)

        self._prev_nic_counters = curr_nic
        self._prev_timestamp = now_mono

        system_summary = {
            "timestamp": now_iso,
            "elapsed_seconds": round(elapsed, 3),
            "bytes_sent_delta": total_sent_delta,
            "bytes_recv_delta": total_recv_delta,
            "download_bps": round((total_recv_delta * 8.0) / elapsed, 2),
            "upload_bps": round((total_sent_delta * 8.0) / elapsed, 2),
            "packets_sent_delta": total_pkts_sent_delta,
            "packets_recv_delta": total_pkts_recv_delta,
            "primary_interface": best_iface,
            "total_bytes_sent": cum_bytes_sent,
            "total_bytes_recv": cum_bytes_recv,
        }
        return system_summary, nic_records
