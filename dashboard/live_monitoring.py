"""Section B: Live Network Monitoring view."""

import pandas as pd
import streamlit as st

from analytics.application_analysis import rank_applications
from analytics.usage_analysis import compute_interface_breakdown, compute_usage_summary
from dashboard.charts import plot_download_upload_line
from database.db_manager import DatabaseManager
from monitoring.traffic_collector import BackgroundCollector, TrafficCollector
from processing.data_cleaning import format_bps, format_bytes


def render_live_monitoring(
    db: DatabaseManager,
    collector: TrafficCollector,
    bg_collector: BackgroundCollector,
) -> None:
    """Render live throughput metrics, interface stats, and active app breakdown."""
    st.header("Live Network Monitoring")

    ctrl_col1, ctrl_col2, ctrl_col3 = st.columns((1, 1, 2))
    with ctrl_col1:
        if st.button("Collect Snapshot Now", type="primary", use_container_width=True):
            collector.collect_once()
            st.rerun()
    with ctrl_col2:
        auto_refresh = st.checkbox("Auto-refresh UI (3s)", value=False)
    with ctrl_col3:
        status_text = (
            f"Background Monitor: **RUNNING** (cycles: {bg_collector.cycles_completed}, interval: {bg_collector.poll_interval}s)"
            if bg_collector.is_running()
            else "Background Monitor: **STOPPED** (toggle in sidebar for continuous capture)"
        )
        st.markdown(status_text)

    def _render_live_body() -> None:
        traffic_df = db.get_traffic_snapshots(hours=1)
        if traffic_df.empty:
            st.info("Waiting for first live network snapshot. Click **Collect Snapshot Now** above.")
            return

        usage = compute_usage_summary(traffic_df)
        latest = traffic_df.iloc[-1]

        m1, m2, m3, m4, m5 = st.columns(5)
        m1.metric("Download Speed", format_bps(usage["current_download_bps"]))
        m2.metric("Upload Speed", format_bps(usage["current_upload_bps"]))
        m3.metric("Peak Download (1h)", format_bps(usage["peak_download_bps"]))
        m4.metric("Active Connections", int(latest["active_connections"]))
        m5.metric("Primary Interface", str(latest.get("primary_interface") or "N/A"))

        st.plotly_chart(
            plot_download_upload_line(traffic_df.tail(120), use_bps=True, title="Live Bandwidth Utilization (Last 1 Hour)"),
            use_container_width=True,
        )

        col_apps, col_nics = st.columns(2)
        with col_apps:
            st.subheader("Live Application Traffic (Last 1 Hour)")
            app_df = db.get_app_usage(hours=1)
            ranked = rank_applications(app_df, top_n=10)
            if ranked.empty:
                st.caption("No application-attributed records yet.")
            else:
                show = ranked.copy()
                show["Downloaded"] = show["bytes_recv"].map(format_bytes)
                show["Uploaded"] = show["bytes_sent"].map(format_bytes)
                show["Total"] = show["total_bytes"].map(format_bytes)
                st.dataframe(
                    show[["app_name", "Downloaded", "Uploaded", "Total", "avg_connections", "share_pct"]],
                    use_container_width=True,
                    hide_index=True,
                )

        with col_nics:
            st.subheader("Network Interface Statistics")
            nic_df = db.get_interface_stats(hours=1)
            nic_summary = compute_interface_breakdown(nic_df)
            if nic_summary.empty:
                st.caption("No interface statistics recorded yet.")
            else:
                show_nic = nic_summary.copy()
                show_nic["Status"] = show_nic["is_up"].map(lambda v: "UP" if v else "DOWN")
                show_nic["Downloaded"] = show_nic["bytes_recv"].map(format_bytes)
                show_nic["Uploaded"] = show_nic["bytes_sent"].map(format_bytes)
                st.dataframe(
                    show_nic[["interface_name", "Status", "speed_mbps", "Downloaded", "Uploaded"]],
                    use_container_width=True,
                    hide_index=True,
                )

    if auto_refresh:
        @st.fragment(run_every="3s")
        def _auto_fragment() -> None:
            _render_live_body()

        _auto_fragment()
    else:
        _render_live_body()
