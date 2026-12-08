"""Section A: Overview Dashboard view."""

import streamlit as st

from analytics.application_analysis import rank_applications
from analytics.usage_analysis import compute_protocol_distribution, compute_usage_summary
from dashboard.charts import (
    plot_application_usage_bar,
    plot_download_upload_line,
    plot_protocol_distribution,
)
from database.db_manager import DatabaseManager
from processing.data_cleaning import format_bps, format_bytes


def render_overview(db: DatabaseManager) -> None:
    """Render top-level KPIs, traffic trend, top apps, and recent alerts."""
    st.header("Overview Dashboard")

    traffic_df = db.get_traffic_snapshots(hours=24)
    app_df = db.get_app_usage(hours=24)
    latest_conns = db.get_connections(latest_only=True)
    anomalies_df = db.get_anomalies(hours=24)
    alerts_df = db.get_alerts(hours=24, limit=10)
    db_counts = db.get_summary_counts()

    usage = compute_usage_summary(traffic_df)

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Current Download Speed", format_bps(usage["current_download_bps"]))
    c2.metric("Current Upload Speed", format_bps(usage["current_upload_bps"]))
    c3.metric("Total Downloaded (24h)", format_bytes(usage["total_recv_bytes"]))
    c4.metric("Total Uploaded (24h)", format_bytes(usage["total_sent_bytes"]))

    c5, c6, c7, c8 = st.columns(4)
    c5.metric("Active Connections", int(len(latest_conns)) if not latest_conns.empty else usage["latest_active_connections"])
    c6.metric("Monitored Applications", db_counts["monitored_apps"])
    c7.metric("Detected Anomalies (24h)", int(len(anomalies_df)))
    c8.metric("Unacknowledged Alerts", db_counts["unacknowledged_alerts"])

    if traffic_df.empty:
        st.info(
            "No monitoring snapshots recorded yet. Use **Single Poll** or **Start Monitor** in the sidebar "
            "to capture live network activity, or click **Load Demo Data** to explore sample analytics and alerts."
        )
        return

    col_left, col_right = st.columns((2, 1))
    with col_left:
        st.plotly_chart(
            plot_download_upload_line(traffic_df.tail(200), use_bps=True, title="Recent Throughput (Download vs Upload)"),
            use_container_width=True,
        )
    with col_right:
        proto_df = compute_protocol_distribution(latest_conns)
        st.plotly_chart(
            plot_protocol_distribution(proto_df, title="Active Protocol Distribution"),
            use_container_width=True,
        )

    top_apps = rank_applications(app_df, top_n=8)
    st.plotly_chart(plot_application_usage_bar(top_apps), use_container_width=True)

    st.subheader("Recent Security Alerts")
    if alerts_df.empty:
        st.success("No security alerts triggered in the last 24 hours.")
    else:
        display_cols = ["timestamp", "severity", "title", "app_name", "remote_ip", "anomaly_score", "observed_behavior"]
        st.dataframe(alerts_df[display_cols], use_container_width=True, hide_index=True)
