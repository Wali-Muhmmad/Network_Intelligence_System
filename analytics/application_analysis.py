"""Application-wise bandwidth consumption and timeline analytics."""

from typing import List, Optional

import pandas as pd

from config.settings import DEFAULT_TOP_APPS
from processing.data_cleaning import clean_app_usage


def rank_applications(
    app_df: pd.DataFrame,
    top_n: Optional[int] = DEFAULT_TOP_APPS,
) -> pd.DataFrame:
    """Aggregate and rank applications by total network consumption."""
    cleaned = clean_app_usage(app_df)
    if cleaned.empty:
        return pd.DataFrame(
            columns=[
                "app_name",
                "bytes_recv",
                "bytes_sent",
                "total_bytes",
                "share_pct",
                "avg_connections",
                "max_unique_ips",
                "observations",
            ]
        )

    agg = (
        cleaned.groupby("app_name", as_index=False)
        .agg(
            bytes_recv=("bytes_recv", "sum"),
            bytes_sent=("bytes_sent", "sum"),
            total_bytes=("total_bytes", "sum"),
            avg_connections=("active_connections", "mean"),
            max_unique_ips=("unique_remote_ips", "max"),
            observations=("timestamp", "count"),
        )
        .sort_values("total_bytes", ascending=False)
    )
    total_all = float(agg["total_bytes"].sum()) or 1.0
    agg["share_pct"] = (agg["total_bytes"] / total_all * 100.0).round(2)
    agg["avg_connections"] = agg["avg_connections"].round(1)
    if top_n is not None and top_n > 0:
        agg = agg.head(top_n)
    return agg.reset_index(drop=True)


def build_application_timeline(
    app_df: pd.DataFrame,
    app_names: Optional[List[str]] = None,
    freq: str = "5min",
) -> pd.DataFrame:
    """Build resampled time-series consumption per application."""
    cleaned = clean_app_usage(app_df)
    if cleaned.empty:
        return pd.DataFrame(columns=["timestamp_dt", "app_name", "bytes_recv", "bytes_sent", "total_bytes"])

    if app_names:
        cleaned = cleaned[cleaned["app_name"].isin(app_names)]
        if cleaned.empty:
            return pd.DataFrame(columns=["timestamp_dt", "app_name", "bytes_recv", "bytes_sent", "total_bytes"])

    cleaned = cleaned.copy()
    cleaned["bucket"] = cleaned["timestamp_dt"].dt.floor(freq)
    timeline = (
        cleaned.groupby(["bucket", "app_name"], as_index=False)
        .agg(
            bytes_recv=("bytes_recv", "sum"),
            bytes_sent=("bytes_sent", "sum"),
            total_bytes=("total_bytes", "sum"),
        )
        .rename(columns={"bucket": "timestamp_dt"})
        .sort_values(["timestamp_dt", "total_bytes"], ascending=[True, False])
    )
    return timeline.reset_index(drop=True)
