"""Section C: Application Analytics view."""

import plotly.express as px
import streamlit as st

from analytics.application_analysis import build_application_timeline, rank_applications
from config.settings import TIME_WINDOW_HOURS
from dashboard.charts import plot_application_usage_bar
from database.db_manager import DatabaseManager
from processing.data_cleaning import format_bytes


def render_application_analytics(db: DatabaseManager) -> None:
    """Render application-wise consumption rankings, comparisons, and timelines."""
    st.header("Application Analytics")

    f1, f2 = st.columns((2, 1))
    with f1:
        window_label = st.selectbox("Time Window", list(TIME_WINDOW_HOURS.keys()), index=1, key="app_window")
    with f2:
        top_n = st.slider("Top Applications", min_value=5, max_value=25, value=10, key="app_top_n")

    hours = TIME_WINDOW_HOURS[window_label]
    app_df = db.get_app_usage(hours=hours)
    if app_df.empty:
        st.info(f"No application usage records found for **{window_label}**.")
        return

    ranked = rank_applications(app_df, top_n=top_n)
    st.plotly_chart(plot_application_usage_bar(ranked), use_container_width=True)

    st.subheader("Application Activity Timeline")
    all_apps = ranked["app_name"].tolist()
    selected_apps = st.multiselect(
        "Filter Applications",
        options=all_apps,
        default=all_apps[: min(5, len(all_apps))],
    )
    freq = "1min" if hours <= 1 else ("15min" if hours <= 24 else "1h")
    timeline = build_application_timeline(app_df, app_names=selected_apps, freq=freq)

    if not timeline.empty:
        timeline = timeline.copy()
        timeline["total_mb"] = timeline["total_bytes"] / (1024.0 * 1024.0)
        fig = px.line(
            timeline,
            x="timestamp_dt",
            y="total_mb",
            color="app_name",
            markers=True,
            title=f"Application Bandwidth Timeline ({window_label})",
            labels={"timestamp_dt": "Time", "total_mb": "Data Consumed (MB)", "app_name": "Application"},
        )
        st.plotly_chart(fig, use_container_width=True)

    st.subheader("Application Usage Breakdown Table")
    table = ranked.copy()
    table["Downloaded"] = table["bytes_recv"].map(format_bytes)
    table["Uploaded"] = table["bytes_sent"].map(format_bytes)
    table["Total"] = table["total_bytes"].map(format_bytes)
    st.dataframe(
        table[
            [
                "app_name",
                "Downloaded",
                "Uploaded",
                "Total",
                "share_pct",
                "avg_connections",
                "max_unique_ips",
                "observations",
            ]
        ],
        use_container_width=True,
        hide_index=True,
    )
    st.caption(
        "Attribution note: Windows per-process bandwidth is estimated using connection-weighted "
        "interface traffic attribution when unprivileged OS APIs do not expose raw per-socket byte counters."
    )
