"""Historical time-windowed network analytics (1h, 24h, 7d, 30d, 90d)."""

from typing import Tuple

import pandas as pd

from config.settings import TIME_WINDOW_HOURS
from processing.data_cleaning import clean_traffic_snapshots


def resample_frequency_for_window(window_label: str) -> str:
    """Choose an appropriate aggregation bucket for a given dashboard window."""
    hours = TIME_WINDOW_HOURS.get(window_label, 24)
    if hours <= 1:
        return "1min"
    if hours <= 24:
        return "15min"
    if hours <= 24 * 7:
        return "1h"
    return "1D"


def build_historical_series(
    traffic_df: pd.DataFrame,
    window_label: str = "Last 24 Hours",
) -> pd.DataFrame:
    """Aggregate traffic snapshots over adaptive time buckets."""
    cleaned = clean_traffic_snapshots(traffic_df)
    if cleaned.empty:
        return pd.DataFrame(
            columns=[
                "timestamp_dt",
                "bytes_recv_delta",
                "bytes_sent_delta",
                "total_bytes",
                "download_bps",
                "upload_bps",
                "active_connections",
            ]
        )

    freq = resample_frequency_for_window(window_label)
    df = cleaned.copy()
    df["bucket"] = df["timestamp_dt"].dt.floor(freq)
    grouped = (
        df.groupby("bucket", as_index=False)
        .agg(
            bytes_recv_delta=("bytes_recv_delta", "sum"),
            bytes_sent_delta=("bytes_sent_delta", "sum"),
            download_bps=("download_bps", "mean"),
            upload_bps=("upload_bps", "mean"),
            active_connections=("active_connections", "mean"),
        )
        .rename(columns={"bucket": "timestamp_dt"})
        .sort_values("timestamp_dt")
    )
    grouped["total_bytes"] = grouped["bytes_recv_delta"] + grouped["bytes_sent_delta"]
    return grouped.reset_index(drop=True)


def build_hourly_and_daily_profiles(traffic_df: pd.DataFrame) -> Tuple[pd.DataFrame, pd.DataFrame]:
    """Compute hourly (0-23) and daily consumption comparisons."""
    cleaned = clean_traffic_snapshots(traffic_df)
    if cleaned.empty:
        empty_hourly = pd.DataFrame(columns=["hour", "bytes_recv", "bytes_sent", "total_bytes", "avg_download_bps"])
        empty_daily = pd.DataFrame(columns=["date", "bytes_recv", "bytes_sent", "total_bytes"])
        return empty_hourly, empty_daily

    df = cleaned.copy()
    local_dt = df["timestamp_dt"].dt.tz_convert(None)
    df["hour"] = local_dt.dt.hour
    df["date"] = local_dt.dt.date.astype(str)

    hourly = (
        df.groupby("hour", as_index=False)
        .agg(
            bytes_recv=("bytes_recv_delta", "sum"),
            bytes_sent=("bytes_sent_delta", "sum"),
            avg_download_bps=("download_bps", "mean"),
        )
        .sort_values("hour")
    )
    hourly["total_bytes"] = hourly["bytes_recv"] + hourly["bytes_sent"]

    daily = (
        df.groupby("date", as_index=False)
        .agg(
            bytes_recv=("bytes_recv_delta", "sum"),
            bytes_sent=("bytes_sent_delta", "sum"),
        )
        .sort_values("date")
    )
    daily["total_bytes"] = daily["bytes_recv"] + daily["bytes_sent"]
    return hourly.reset_index(drop=True), daily.reset_index(drop=True)
