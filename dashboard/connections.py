"""Section E: Network Connections Monitor view."""

import streamlit as st

from analytics.usage_analysis import compute_protocol_distribution
from dashboard.charts import plot_connection_timeline, plot_protocol_distribution
from database.db_manager import DatabaseManager


def render_connections(db: DatabaseManager) -> None:
    """Render active and historical socket connections with protocol and timeline charts."""
    st.header("Network Connections")

    mode = st.radio(
        "View Mode",
        ["Latest Snapshot", "Recent History (Last 1 Hour)", "Recent History (Last 24 Hours)"],
        horizontal=True,
    )

    if mode == "Latest Snapshot":
        conn_df = db.get_connections(latest_only=True)
        hist_df = db.get_connections(hours=1, limit=2000)
    elif mode == "Recent History (Last 1 Hour)":
        conn_df = db.get_connections(hours=1, limit=1500)
        hist_df = conn_df
    else:
        conn_df = db.get_connections(hours=24, limit=2500)
        hist_df = conn_df

    if conn_df.empty:
        st.info("No connection records captured yet. Collect a snapshot or start background monitoring.")
        return

    c_left, c_right = st.columns((1, 2))
    with c_left:
        proto_df = compute_protocol_distribution(conn_df)
        st.plotly_chart(plot_protocol_distribution(proto_df), use_container_width=True)
    with c_right:
        st.plotly_chart(plot_connection_timeline(hist_df), use_container_width=True)

    st.subheader("Connection Explorer")
    f1, f2, f3, f4 = st.columns(4)
    with f1:
        proto_filter = st.selectbox("Protocol", ["All", "TCP", "UDP"], key="conn_proto")
    with f2:
        scope_filter = st.selectbox("Destination Scope", ["All", "External Only", "Local / Private Only"], key="conn_scope")
    with f3:
        status_options = ["All"] + sorted(conn_df["status"].dropna().unique().tolist())
        status_filter = st.selectbox("State", status_options, key="conn_status")
    with f4:
        app_query = st.text_input("Filter Application / IP", value="", key="conn_search").strip().lower()

    filtered = conn_df.copy()
    if proto_filter != "All":
        filtered = filtered[filtered["protocol"] == proto_filter]
    if scope_filter == "External Only":
        filtered = filtered[filtered["is_external"].astype(bool)]
    elif scope_filter == "Local / Private Only":
        filtered = filtered[~filtered["is_external"].astype(bool)]
    if status_filter != "All":
        filtered = filtered[filtered["status"] == status_filter]
    if app_query:
        mask = (
            filtered["app_name"].astype(str).str.lower().str.contains(app_query, na=False)
            | filtered["remote_ip"].astype(str).str.lower().str.contains(app_query, na=False)
        )
        filtered = filtered[mask]

    cols = [
        "timestamp",
        "app_name",
        "pid",
        "protocol",
        "local_ip",
        "local_port",
        "remote_ip",
        "remote_port",
        "status",
        "is_external",
    ]
    available_cols = [c for c in cols if c in filtered.columns]
    st.caption(f"Showing {len(filtered)} connection rows.")
    st.dataframe(filtered[available_cols], use_container_width=True, hide_index=True)
