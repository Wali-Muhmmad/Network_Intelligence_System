"""Data cleaning and formatting utilities for network monitoring records."""

from typing import Union

import numpy as np
import pandas as pd


def format_bytes(num_bytes: Union[int, float]) -> str:
    """Format a byte count into a human-readable string."""
    value = float(max(0.0, num_bytes or 0.0))
    units = ("B", "KB", "MB", "GB", "TB")
    for unit in units:
        if value < 1024.0 or unit == units[-1]:
            return f"{value:.2f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024.0
    return f"{value:.2f} TB"


def format_bps(bps: Union[int, float]) -> str:
    """Format bits-per-second into a readable throughput string."""
    value = float(max(0.0, bps or 0.0))
    units = ("bps", "Kbps", "Mbps", "Gbps")
    for unit in units:
        if value < 1000.0 or unit == units[-1]:
            return f"{value:.2f} {unit}"
        value /= 1000.0
    return f"{value:.2f} Gbps"


def _ensure_datetime(df: pd.DataFrame) -> pd.DataFrame:
    if "timestamp_dt" not in df.columns and "timestamp" in df.columns:
        df["timestamp_dt"] = pd.to_datetime(df["timestamp"], utc=True, errors="coerce")
    return df


def clean_traffic_snapshots(df: pd.DataFrame) -> pd.DataFrame:
    """Clean and normalize system-wide traffic snapshot records."""
    if df is None or df.empty:
        return pd.DataFrame()
    cleaned = df.copy()
    cleaned = _ensure_datetime(cleaned)
    cleaned = cleaned.dropna(subset=["timestamp_dt"]).sort_values("timestamp_dt")
    cleaned = cleaned.drop_duplicates(subset=["timestamp"], keep="last")

    numeric_cols = [
        "bytes_sent_delta",
        "bytes_recv_delta",
        "download_bps",
        "upload_bps",
        "packets_sent_delta",
        "packets_recv_delta",
        "active_connections",
        "active_apps",
        "total_bytes_sent",
        "total_bytes_recv",
    ]
    for col in numeric_cols:
        if col in cleaned.columns:
            cleaned[col] = pd.to_numeric(cleaned[col], errors="coerce").fillna(0).clip(lower=0)
    return cleaned.reset_index(drop=True)


def clean_app_usage(df: pd.DataFrame) -> pd.DataFrame:
    """Clean and normalize application-wise usage records."""
    if df is None or df.empty:
        return pd.DataFrame()
    cleaned = df.copy()
    cleaned = _ensure_datetime(cleaned)
    cleaned = cleaned.dropna(subset=["timestamp_dt"]).sort_values("timestamp_dt")
    cleaned["app_name"] = cleaned.get("app_name", "unknown").fillna("unknown").astype(str).str.strip()

    for col in ("bytes_sent", "bytes_recv", "total_bytes", "active_connections", "unique_remote_ips"):
        if col in cleaned.columns:
            cleaned[col] = pd.to_numeric(cleaned[col], errors="coerce").fillna(0).clip(lower=0)
    if "bytes_sent" in cleaned.columns and "bytes_recv" in cleaned.columns:
        cleaned["total_bytes"] = cleaned["bytes_sent"] + cleaned["bytes_recv"]
    return cleaned.reset_index(drop=True)


def clean_connections(df: pd.DataFrame) -> pd.DataFrame:
    """Clean and normalize network connection records."""
    if df is None or df.empty:
        return pd.DataFrame()
    cleaned = df.copy()
    cleaned = _ensure_datetime(cleaned)
    cleaned = cleaned.dropna(subset=["timestamp_dt"]).sort_values("timestamp_dt")
    if "protocol" in cleaned.columns:
        cleaned["protocol"] = cleaned["protocol"].fillna("UNKNOWN").astype(str).str.upper()
    if "status" in cleaned.columns:
        cleaned["status"] = cleaned["status"].fillna("NONE").astype(str).str.upper()
    if "app_name" in cleaned.columns:
        cleaned["app_name"] = cleaned["app_name"].fillna("unknown").astype(str)
    if "is_external" in cleaned.columns:
        cleaned["is_external"] = cleaned["is_external"].fillna(0).astype(int).astype(bool)
    return cleaned.reset_index(drop=True)


def safe_zscore(series: pd.Series, min_std: float = 1.0) -> pd.Series:
    """Compute robust Z-score with a minimum standard deviation floor."""
    values = pd.to_numeric(series, errors="coerce").fillna(0.0).astype(float)
    if len(values) < 2:
        return pd.Series(np.zeros(len(values)), index=series.index)
    mean = float(values.mean())
    std = max(float(values.std(ddof=0)), min_std)
    return (values - mean) / std
