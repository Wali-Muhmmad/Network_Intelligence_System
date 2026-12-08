"""Data mining for peak hours, frequent apps, repeated destinations, and baselines."""

from typing import Any, Dict, List

import numpy as np
import pandas as pd

from analytics.historical_analysis import build_hourly_and_daily_profiles
from processing.data_cleaning import clean_app_usage, clean_connections, clean_traffic_snapshots


def mine_network_patterns(
    traffic_df: pd.DataFrame,
    app_df: pd.DataFrame,
    connections_df: pd.DataFrame,
) -> Dict[str, Any]:
    """Discover usage patterns, baselines, and shifts in historical network activity."""
    cleaned_traffic = clean_traffic_snapshots(traffic_df)
    cleaned_apps = clean_app_usage(app_df)
    cleaned_conns = clean_connections(connections_df)

    hourly, daily = build_hourly_and_daily_profiles(cleaned_traffic)

    peak_hours: List[int] = []
    quiet_hours: List[int] = []
    if not hourly.empty:
        peak_hours = [int(h) for h in hourly.sort_values("total_bytes", ascending=False).head(3)["hour"].tolist()]
        quiet_hours = [int(h) for h in hourly.sort_values("total_bytes", ascending=True).head(3)["hour"].tolist()]

    # Frequently active applications
    frequent_apps = pd.DataFrame(columns=["app_name", "snapshot_presence_pct", "total_bytes", "avg_connections"])
    app_baselines = pd.DataFrame(
        columns=["app_name", "mean_sent", "std_sent", "p95_sent", "mean_recv", "std_recv", "p95_recv", "mean_conns"]
    )
    if not cleaned_apps.empty:
        total_timestamps = max(1, cleaned_apps["timestamp"].nunique())
        frequent_apps = (
            cleaned_apps.groupby("app_name", as_index=False)
            .agg(
                active_snapshots=("timestamp", "nunique"),
                total_bytes=("total_bytes", "sum"),
                avg_connections=("active_connections", "mean"),
            )
            .sort_values(["active_snapshots", "total_bytes"], ascending=False)
        )
        frequent_apps["snapshot_presence_pct"] = (
            frequent_apps["active_snapshots"] / float(total_timestamps) * 100.0
        ).round(1)
        frequent_apps["avg_connections"] = frequent_apps["avg_connections"].round(1)

        app_baselines = (
            cleaned_apps.groupby("app_name", as_index=False)
            .agg(
                mean_sent=("bytes_sent", "mean"),
                std_sent=("bytes_sent", lambda s: float(np.std(s, ddof=0))),
                p95_sent=("bytes_sent", lambda s: float(np.percentile(s, 95))),
                mean_recv=("bytes_recv", "mean"),
                std_recv=("bytes_recv", lambda s: float(np.std(s, ddof=0))),
                p95_recv=("bytes_recv", lambda s: float(np.percentile(s, 95))),
                mean_conns=("active_connections", "mean"),
            )
            .sort_values("mean_recv", ascending=False)
            .reset_index(drop=True)
        )

    # Repeated destination endpoints
    repeated_destinations = pd.DataFrame(
        columns=["app_name", "remote_ip", "remote_port", "protocol", "occurrences", "is_external"]
    )
    if not cleaned_conns.empty:
        ext = cleaned_conns[cleaned_conns["remote_ip"].notna() & (cleaned_conns["remote_ip"] != "")]
        if not ext.empty:
            repeated_destinations = (
                ext.groupby(["app_name", "remote_ip", "remote_port", "protocol"], as_index=False, dropna=False)
                .agg(occurrences=("timestamp", "count"), is_external=("is_external", "max"))
                .sort_values("occurrences", ascending=False)
                .head(25)
                .reset_index(drop=True)
            )

    # Usage shift detection (recent half vs earlier half)
    usage_shift_pct = 0.0
    if len(cleaned_traffic) >= 6:
        mid = len(cleaned_traffic) // 2
        early_mean = float(
            (cleaned_traffic.iloc[:mid]["bytes_recv_delta"] + cleaned_traffic.iloc[:mid]["bytes_sent_delta"]).mean()
        )
        recent_mean = float(
            (cleaned_traffic.iloc[mid:]["bytes_recv_delta"] + cleaned_traffic.iloc[mid:]["bytes_sent_delta"]).mean()
        )
        if early_mean > 0:
            usage_shift_pct = round(((recent_mean - early_mean) / early_mean) * 100.0, 2)

    return {
        "peak_hours": peak_hours,
        "quiet_hours": quiet_hours,
        "hourly_profile": hourly,
        "daily_profile": daily,
        "frequent_apps": frequent_apps.reset_index(drop=True),
        "app_baselines": app_baselines,
        "repeated_destinations": repeated_destinations,
        "usage_shift_pct": usage_shift_pct,
    }
