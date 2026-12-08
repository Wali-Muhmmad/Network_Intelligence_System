"""Overall network usage, throughput, protocol, and interface analytics."""

from typing import Any, Dict

import pandas as pd

from processing.data_cleaning import clean_connections, clean_traffic_snapshots


def compute_usage_summary(traffic_df: pd.DataFrame) -> Dict[str, Any]:
    """Compute aggregate traffic metrics from cleaned traffic snapshots."""
    cleaned = clean_traffic_snapshots(traffic_df)
    if cleaned.empty:
        return {
            "snapshot_count": 0,
            "total_recv_bytes": 0,
            "total_sent_bytes": 0,
            "total_bytes": 0,
            "avg_download_bps": 0.0,
            "peak_download_bps": 0.0,
            "avg_upload_bps": 0.0,
            "peak_upload_bps": 0.0,
            "current_download_bps": 0.0,
            "current_upload_bps": 0.0,
            "latest_active_connections": 0,
            "latest_active_apps": 0,
        }

    total_recv = int(cleaned["bytes_recv_delta"].sum())
    total_sent = int(cleaned["bytes_sent_delta"].sum())
    latest = cleaned.iloc[-1]

    return {
        "snapshot_count": int(len(cleaned)),
        "total_recv_bytes": total_recv,
        "total_sent_bytes": total_sent,
        "total_bytes": total_recv + total_sent,
        "avg_download_bps": float(cleaned["download_bps"].mean()),
        "peak_download_bps": float(cleaned["download_bps"].max()),
        "avg_upload_bps": float(cleaned["upload_bps"].mean()),
        "peak_upload_bps": float(cleaned["upload_bps"].max()),
        "current_download_bps": float(latest["download_bps"]),
        "current_upload_bps": float(latest["upload_bps"]),
        "latest_active_connections": int(latest["active_connections"]),
        "latest_active_apps": int(latest["active_apps"]),
    }


def compute_protocol_distribution(connections_df: pd.DataFrame) -> pd.DataFrame:
    """Summarize connection counts and shares by network protocol."""
    cleaned = clean_connections(connections_df)
    if cleaned.empty:
        return pd.DataFrame(columns=["protocol", "count", "percentage"])
    counts = (
        cleaned.groupby("protocol", as_index=False)
        .size()
        .rename(columns={"size": "count"})
        .sort_values("count", ascending=False)
    )
    total = float(counts["count"].sum()) or 1.0
    counts["percentage"] = (counts["count"] / total * 100.0).round(2)
    return counts.reset_index(drop=True)


def compute_interface_breakdown(interface_df: pd.DataFrame) -> pd.DataFrame:
    """Aggregate sent and received traffic per network interface."""
    if interface_df is None or interface_df.empty:
        return pd.DataFrame(
            columns=["interface_name", "is_up", "speed_mbps", "bytes_recv", "bytes_sent", "total_bytes"]
        )
    grouped = (
        interface_df.groupby("interface_name", as_index=False)
        .agg(
            is_up=("is_up", "last"),
            speed_mbps=("speed_mbps", "last"),
            bytes_recv=("bytes_recv_delta", "sum"),
            bytes_sent=("bytes_sent_delta", "sum"),
        )
    )
    grouped["total_bytes"] = grouped["bytes_recv"] + grouped["bytes_sent"]
    return grouped.sort_values("total_bytes", ascending=False).reset_index(drop=True)
