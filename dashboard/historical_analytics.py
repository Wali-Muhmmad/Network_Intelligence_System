"""Section D: Historical Network Analytics & Pattern Mining view."""

import streamlit as st

from analytics.historical_analysis import build_historical_series, build_hourly_and_daily_profiles
from analytics.pattern_mining import mine_network_patterns
from analytics.usage_analysis import compute_usage_summary
from config.settings import TIME_WINDOW_HOURS
from dashboard.charts import plot_daily_usage, plot_download_upload_line, plot_hourly_usage
from database.db_manager import DatabaseManager
from processing.data_cleaning import format_bps, format_bytes


def render_historical_analytics(db: DatabaseManager) -> None:
    """Render time-filtered historical trends, hourly/daily profiles, and mined patterns."""
    st.header("Historical Network Analytics")

    window_label = st.selectbox(
        "Select Analysis Period",
        list(TIME_WINDOW_HOURS.keys()),
        index=1,
        key="hist_window",
    )
    hours = TIME_WINDOW_HOURS[window_label]

    traffic_df = db.get_traffic_snapshots(hours=hours)
    app_df = db.get_app_usage(hours=hours)
    conn_df = db.get_connections(hours=hours, limit=5000)

    if traffic_df.empty:
        st.info(
            f"No historical records available yet for **{window_label}**. "
            "Records accumulate automatically once monitoring is active."
        )
        return

    summary = compute_usage_summary(traffic_df)
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Downloaded", format_bytes(summary["total_recv_bytes"]))
    m2.metric("Uploaded", format_bytes(summary["total_sent_bytes"]))
    m3.metric("Average Download", format_bps(summary["avg_download_bps"]))
    m4.metric("Peak Download", format_bps(summary["peak_download_bps"]))

    series_df = build_historical_series(traffic_df, window_label=window_label)
    st.plotly_chart(
        plot_download_upload_line(series_df, use_bps=False, title=f"Historical Data Consumption ({window_label})"),
        use_container_width=True,
    )

    hourly_df, daily_df = build_hourly_and_daily_profiles(traffic_df)
    c_left, c_right = st.columns(2)
    with c_left:
        st.plotly_chart(plot_hourly_usage(hourly_df), use_container_width=True)
    with c_right:
        st.plotly_chart(plot_daily_usage(daily_df), use_container_width=True)

    st.subheader("Discovered Network Usage Patterns")
    patterns = mine_network_patterns(traffic_df, app_df, conn_df)

    p1, p2, p3 = st.columns(3)
    peak_str = ", ".join(f"{h:02d}:00" for h in patterns["peak_hours"]) or "N/A"
    quiet_str = ", ".join(f"{h:02d}:00" for h in patterns["quiet_hours"]) or "N/A"
    p1.metric("Peak Usage Hours (UTC)", peak_str)
    p2.metric("Quiet Usage Hours (UTC)", quiet_str)
    p3.metric("Recent vs Early Shift", f"{patterns['usage_shift_pct']:+.1f}%")

    tab1, tab2, tab3 = st.tabs(["Frequently Active Apps", "Repeated Destinations", "App Baselines"])
    with tab1:
        freq_apps = patterns["frequent_apps"]
        if freq_apps.empty:
            st.caption("No application pattern records yet.")
        else:
            st.dataframe(freq_apps, use_container_width=True, hide_index=True)
    with tab2:
        rep_dest = patterns["repeated_destinations"]
        if rep_dest.empty:
            st.caption("No repeated remote endpoints recorded yet.")
        else:
            st.dataframe(rep_dest, use_container_width=True, hide_index=True)
    with tab3:
        baselines = patterns["app_baselines"]
        if baselines.empty:
            st.caption("No baseline statistics available yet.")
        else:
            st.dataframe(baselines, use_container_width=True, hide_index=True)
