"""Feature extraction for system-wide and per-application ML anomaly detection."""

from typing import List, Optional, Tuple

import numpy as np
import pandas as pd

from processing.data_cleaning import clean_app_usage, clean_connections, clean_traffic_snapshots, safe_zscore

APP_FEATURE_COLUMNS: List[str] = [
    "bytes_sent",
    "bytes_recv",
    "total_bytes",
    "upload_ratio",
    "active_connections",
    "unique_remote_ips",
    "external_conn_ratio",
    "tcp_ratio",
    "udp_ratio",
    "hour_of_day",
    "is_night_hour",
    "app_sent_zscore",
    "app_recv_zscore",
    "app_conn_zscore",
]

TRAFFIC_FEATURE_COLUMNS: List[str] = [
    "bytes_sent_delta",
    "bytes_recv_delta",
    "total_bytes_delta",
    "upload_to_download_ratio",
    "download_bps",
    "upload_bps",
    "packets_sent_delta",
    "packets_recv_delta",
    "bytes_per_packet",
    "active_connections",
    "active_apps",
    "hour_of_day",
    "day_of_week",
    "is_night_hour",
    "recv_zscore",
    "sent_zscore",
]


def extract_traffic_features(traffic_df: pd.DataFrame) -> Tuple[pd.DataFrame, pd.DataFrame]:
    """Build ML features from system-wide traffic snapshots.

    Returns (features_df, enriched_metadata_df).
    """
    cleaned = clean_traffic_snapshots(traffic_df)
    if cleaned.empty:
        return pd.DataFrame(columns=TRAFFIC_FEATURE_COLUMNS), pd.DataFrame()

    meta = cleaned.copy()
    meta["total_bytes_delta"] = meta["bytes_sent_delta"] + meta["bytes_recv_delta"]
    meta["upload_to_download_ratio"] = meta["bytes_sent_delta"] / (meta["bytes_recv_delta"] + 1.0)
    total_packets = meta["packets_sent_delta"] + meta["packets_recv_delta"]
    meta["bytes_per_packet"] = np.where(total_packets > 0, meta["total_bytes_delta"] / total_packets, 0.0)

    local_dt = meta["timestamp_dt"].dt.tz_convert(None)
    meta["hour_of_day"] = local_dt.dt.hour.astype(float)
    meta["day_of_week"] = local_dt.dt.dayofweek.astype(float)
    meta["is_night_hour"] = ((local_dt.dt.hour >= 0) & (local_dt.dt.hour < 6)).astype(float)
    meta["recv_zscore"] = safe_zscore(meta["bytes_recv_delta"], min_std=1024.0)
    meta["sent_zscore"] = safe_zscore(meta["bytes_sent_delta"], min_std=1024.0)

    features = meta[TRAFFIC_FEATURE_COLUMNS].replace([np.inf, -np.inf], 0.0).fillna(0.0)
    return features, meta


def extract_app_features(
    app_df: pd.DataFrame,
    connections_df: Optional[pd.DataFrame] = None,
) -> Tuple[pd.DataFrame, pd.DataFrame]:
    """Build per-application, per-timestamp feature vectors for anomaly detection.

    Returns (features_df, enriched_metadata_df).
    """
    cleaned_apps = clean_app_usage(app_df)
    if cleaned_apps.empty:
        return pd.DataFrame(columns=APP_FEATURE_COLUMNS), pd.DataFrame()

    meta = cleaned_apps.copy()
    meta["upload_ratio"] = meta["bytes_sent"] / (meta["total_bytes"] + 1.0)

    # Enrich with connection protocol & external ratios when available
    cleaned_conns = clean_connections(connections_df) if connections_df is not None else pd.DataFrame()
    if not cleaned_conns.empty:
        conn_agg = (
            cleaned_conns.assign(
                is_tcp=(cleaned_conns["protocol"] == "TCP").astype(float),
                is_udp=(cleaned_conns["protocol"] == "UDP").astype(float),
                is_ext=cleaned_conns["is_external"].astype(float),
            )
            .groupby(["timestamp", "app_name"], as_index=False)
            .agg(
                external_conn_ratio=("is_ext", "mean"),
                tcp_ratio=("is_tcp", "mean"),
                udp_ratio=("is_udp", "mean"),
                sample_remote_ip=("remote_ip", lambda s: next((x for x in s if pd.notna(x) and x), None)),
                sample_remote_port=("remote_port", lambda s: next((int(x) for x in s if pd.notna(x)), None)),
                sample_protocol=("protocol", "first"),
            )
        )
        meta = meta.merge(conn_agg, on=["timestamp", "app_name"], how="left")
    else:
        meta["external_conn_ratio"] = 0.0
        meta["tcp_ratio"] = 1.0
        meta["udp_ratio"] = 0.0
        meta["sample_remote_ip"] = None
        meta["sample_remote_port"] = None
        meta["sample_protocol"] = "TCP"

    for col, default in (("external_conn_ratio", 0.0), ("tcp_ratio", 0.0), ("udp_ratio", 0.0)):
        meta[col] = pd.to_numeric(meta[col], errors="coerce").fillna(default)

    local_dt = meta["timestamp_dt"].dt.tz_convert(None)
    meta["hour_of_day"] = local_dt.dt.hour.astype(float)
    meta["is_night_hour"] = ((local_dt.dt.hour >= 0) & (local_dt.dt.hour < 6)).astype(float)

    # Compute per-application baseline deviations
    meta["app_sent_zscore"] = 0.0
    meta["app_recv_zscore"] = 0.0
    meta["app_conn_zscore"] = 0.0
    for app_name, grp in meta.groupby("app_name"):
        idx = grp.index
        meta.loc[idx, "app_sent_zscore"] = safe_zscore(grp["bytes_sent"], min_std=512.0)
        meta.loc[idx, "app_recv_zscore"] = safe_zscore(grp["bytes_recv"], min_std=512.0)
        meta.loc[idx, "app_conn_zscore"] = safe_zscore(grp["active_connections"], min_std=1.0)

    features = meta[APP_FEATURE_COLUMNS].replace([np.inf, -np.inf], 0.0).fillna(0.0)
    return features, meta
