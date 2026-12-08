"""Reusable Plotly chart builders for the Network Intelligence Dashboard."""

from typing import Optional

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go


def _apply_layout(fig: go.Figure, title: str, height: int = 360) -> go.Figure:
    fig.update_layout(
        title=title,
        height=height,
        margin=dict(l=20, r=20, t=45, b=20),
        legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1),
        hovermode="x unified",
    )
    return fig


def plot_download_upload_line(df: pd.DataFrame, use_bps: bool = True, title: str = "Download vs Upload Traffic") -> go.Figure:
    """Line chart comparing download and upload rates or bytes over time."""
    fig = go.Figure()
    if df is None or df.empty:
        return _apply_layout(fig, title)

    x_col = "timestamp_dt" if "timestamp_dt" in df.columns else "timestamp"
    if use_bps and "download_bps" in df.columns:
        down_vals = df["download_bps"] / 1000.0
        up_vals = df["upload_bps"] / 1000.0
        unit = "Kbps"
    else:
        down_vals = df.get("bytes_recv_delta", df.get("bytes_recv", 0)) / 1024.0
        up_vals = df.get("bytes_sent_delta", df.get("bytes_sent", 0)) / 1024.0
        unit = "KB"

    fig.add_trace(
        go.Scatter(
            x=df[x_col],
            y=down_vals,
            mode="lines",
            name=f"Download ({unit})",
            line=dict(color="#00A6FB", width=2),
            fill="tozeroy",
            fillcolor="rgba(0, 166, 251, 0.12)",
        )
    )
    fig.add_trace(
        go.Scatter(
            x=df[x_col],
            y=up_vals,
            mode="lines",
            name=f"Upload ({unit})",
            line=dict(color="#F97316", width=2),
            fill="tozeroy",
            fillcolor="rgba(249, 115, 22, 0.12)",
        )
    )
    fig.update_yaxes(title_text=unit)
    return _apply_layout(fig, title)


def plot_application_usage_bar(app_rank_df: pd.DataFrame, title: str = "Top Applications by Data Consumption") -> go.Figure:
    """Grouped horizontal bar chart comparing app download and upload MB."""
    fig = go.Figure()
    if app_rank_df is None or app_rank_df.empty:
        return _apply_layout(fig, title)

    plot_df = app_rank_df.sort_values("total_bytes", ascending=True).copy()
    plot_df["recv_mb"] = plot_df["bytes_recv"] / (1024.0 * 1024.0)
    plot_df["sent_mb"] = plot_df["bytes_sent"] / (1024.0 * 1024.0)

    fig.add_trace(
        go.Bar(
            y=plot_df["app_name"],
            x=plot_df["recv_mb"],
            name="Downloaded (MB)",
            orientation="h",
            marker_color="#0EA5E9",
        )
    )
    fig.add_trace(
        go.Bar(
            y=plot_df["app_name"],
            x=plot_df["sent_mb"],
            name="Uploaded (MB)",
            orientation="h",
            marker_color="#F59E0B",
        )
    )
    fig.update_layout(barmode="stack")
    fig.update_xaxes(title_text="Data Consumed (MB)")
    return _apply_layout(fig, title, height=max(320, 35 * len(plot_df) + 100))


def plot_hourly_usage(hourly_df: pd.DataFrame, title: str = "Hourly Network Usage Pattern (UTC)") -> go.Figure:
    """Bar chart of network traffic aggregated by hour of day."""
    if hourly_df is None or hourly_df.empty:
        return _apply_layout(go.Figure(), title)
    plot_df = hourly_df.copy()
    plot_df["total_mb"] = plot_df["total_bytes"] / (1024.0 * 1024.0)
    fig = px.bar(
        plot_df,
        x="hour",
        y="total_mb",
        labels={"hour": "Hour of Day (0–23)", "total_mb": "Total Traffic (MB)"},
        color="total_mb",
        color_continuous_scale="Blues",
    )
    fig.update_layout(coloraxis_showscale=False)
    return _apply_layout(fig, title)


def plot_daily_usage(daily_df: pd.DataFrame, title: str = "Daily Network Consumption") -> go.Figure:
    """Bar chart comparing download and upload consumption across days."""
    fig = go.Figure()
    if daily_df is None or daily_df.empty:
        return _apply_layout(fig, title)
    fig.add_trace(
        go.Bar(
            x=daily_df["date"],
            y=daily_df["bytes_recv"] / (1024.0 * 1024.0),
            name="Downloaded (MB)",
            marker_color="#0284C7",
        )
    )
    fig.add_trace(
        go.Bar(
            x=daily_df["date"],
            y=daily_df["bytes_sent"] / (1024.0 * 1024.0),
            name="Uploaded (MB)",
            marker_color="#EA580C",
        )
    )
    fig.update_layout(barmode="group")
    fig.update_yaxes(title_text="MB")
    return _apply_layout(fig, title)


def plot_protocol_distribution(proto_df: pd.DataFrame, title: str = "Protocol Distribution") -> go.Figure:
    """Donut chart of TCP/UDP protocol breakdown."""
    if proto_df is None or proto_df.empty:
        return _apply_layout(go.Figure(), title, height=320)
    fig = px.pie(
        proto_df,
        names="protocol",
        values="count",
        hole=0.48,
        color_discrete_sequence=["#0EA5E9", "#F97316", "#10B981", "#8B5CF6"],
    )
    return _apply_layout(fig, title, height=320)


def plot_connection_timeline(conn_df: pd.DataFrame, title: str = "Connection Activity Timeline") -> go.Figure:
    """Line chart of active connections over time split by external vs local."""
    if conn_df is None or conn_df.empty:
        return _apply_layout(go.Figure(), title)
    df = conn_df.copy()
    if "timestamp_dt" not in df.columns:
        df["timestamp_dt"] = pd.to_datetime(df["timestamp"], utc=True, errors="coerce")
    df["scope"] = df["is_external"].map({True: "External", False: "Local / Private", 1: "External", 0: "Local / Private"})
    grouped = (
        df.groupby(["timestamp_dt", "scope"], as_index=False)
        .size()
        .rename(columns={"size": "connections"})
        .sort_values("timestamp_dt")
    )
    fig = px.line(
        grouped,
        x="timestamp_dt",
        y="connections",
        color="scope",
        markers=True,
        labels={"timestamp_dt": "Timestamp", "connections": "Connections"},
    )
    return _apply_layout(fig, title)


def plot_anomaly_timeline(anom_df: pd.DataFrame, title: str = "Anomaly Score Timeline") -> go.Figure:
    """Scatter timeline of detected anomalies colored by severity."""
    if anom_df is None or anom_df.empty:
        return _apply_layout(go.Figure(), title)
    df = anom_df.copy()
    if "timestamp_dt" not in df.columns:
        df["timestamp_dt"] = pd.to_datetime(df["timestamp"], utc=True, errors="coerce")
    color_map = {
        "CRITICAL": "#DC2626",
        "HIGH": "#EA580C",
        "MEDIUM": "#D97706",
        "LOW": "#0284C7",
    }
    fig = px.scatter(
        df,
        x="timestamp_dt",
        y="anomaly_score",
        color="severity",
        hover_data=["app_name", "remote_ip", "remote_port", "model_name"],
        color_discrete_map=color_map,
        labels={"timestamp_dt": "Time", "anomaly_score": "Anomaly Score"},
    )
    fig.update_traces(marker=dict(size=10))
    fig.update_yaxes(range=[0, 1.05])
    return _apply_layout(fig, title)


def plot_anomaly_distribution(anom_df: pd.DataFrame, title: str = "Anomaly Distribution by Severity & App") -> go.Figure:
    """Bar chart showing anomaly counts across applications and severities."""
    if anom_df is None or anom_df.empty:
        return _apply_layout(go.Figure(), title)
    grouped = anom_df.groupby(["app_name", "severity"], as_index=False).size().rename(columns={"size": "count"})
    fig = px.bar(
        grouped,
        x="app_name",
        y="count",
        color="severity",
        barmode="stack",
        color_discrete_map={
            "CRITICAL": "#DC2626",
            "HIGH": "#EA580C",
            "MEDIUM": "#D97706",
            "LOW": "#0284C7",
        },
        labels={"app_name": "Application", "count": "Anomaly Count"},
    )
    return _apply_layout(fig, title)
