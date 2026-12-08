"""Main Streamlit entry point for the AI-Powered Laptop Network Intelligence System."""

import streamlit as st

from alerts.alert_generator import AlertGenerator
from config.settings import APP_ICON, APP_TITLE, DEFAULT_POLL_INTERVAL_SECONDS, TIME_WINDOW_HOURS
from dashboard.application_analytics import render_application_analytics
from dashboard.connections import render_connections
from dashboard.historical_analytics import render_historical_analytics
from dashboard.live_monitoring import render_live_monitoring
from dashboard.overview import render_overview
from dashboard.security_alerts import render_anomaly_detection, render_security_alerts
from database.db_manager import DatabaseManager
from database.demo_data import load_demo_dataset
from monitoring.traffic_collector import BackgroundCollector, TrafficCollector
from processing.data_cleaning import format_bytes
from reports.report_generator import ReportGenerator

st.set_page_config(page_title=APP_TITLE, page_icon=APP_ICON, layout="wide")


@st.cache_resource
def get_shared_services():
    """Initialize singleton database manager, traffic collector, and background worker."""
    db = DatabaseManager()
    collector = TrafficCollector(db_manager=db)
    bg_collector = BackgroundCollector(collector=collector, poll_interval=DEFAULT_POLL_INTERVAL_SECONDS)
    return db, collector, bg_collector


def render_reports_page(db: DatabaseManager) -> None:
    """Section H: Interactive report generation and export."""
    st.header("Reports & Exports")

    window_label = st.selectbox("Report Period", list(TIME_WINDOW_HOURS.keys()), index=1, key="report_window")
    generator = ReportGenerator(db)
    md_report = generator.generate_markdown_report(window_label=window_label)
    json_report = generator.generate_json_report(window_label=window_label)

    c1, c2, c3 = st.columns(3)
    with c1:
        st.download_button(
            "Download Markdown Report (.md)",
            data=md_report,
            file_name=f"network_report_{window_label.lower().replace(' ', '_')}.md",
            mime="text/markdown",
            use_container_width=True,
        )
    with c2:
        st.download_button(
            "Download JSON Report (.json)",
            data=json_report,
            file_name=f"network_report_{window_label.lower().replace(' ', '_')}.json",
            mime="application/json",
            use_container_width=True,
        )
    with c3:
        if st.button("Save Report to data/reports/", use_container_width=True):
            saved = generator.save_report(
                md_report,
                f"network_report_{window_label.lower().replace(' ', '_')}.md",
            )
            st.success(f"Saved report to `{saved}`")

    st.markdown("---")
    st.markdown(md_report)


def main() -> None:
    db, collector, bg_collector = get_shared_services()

    with st.sidebar:
        st.title(f"{APP_ICON} Network Intelligence")
        st.caption("Windows Laptop Monitoring & Explainable Anomaly Detection")

        page = st.radio(
            "Navigation",
            [
                "Overview Dashboard",
                "Live Monitoring",
                "Application Analytics",
                "Historical Analytics",
                "Network Connections",
                "Anomaly Detection",
                "Security Alerts",
                "Reports",
            ],
        )

        st.markdown("---")
        st.subheader("Live Collector Controls")
        interval = st.slider("Poll Interval (seconds)", min_value=1.0, max_value=10.0, value=float(bg_collector.poll_interval), step=0.5)
        bg_collector.poll_interval = interval

        b1, b2 = st.columns(2)
        with b1:
            if not bg_collector.is_running():
                if st.button("Start Monitor", type="primary", use_container_width=True):
                    bg_collector.start()
                    st.rerun()
            else:
                if st.button("Stop Monitor", use_container_width=True):
                    bg_collector.stop()
                    st.rerun()
        with b2:
            if st.button("Single Poll", use_container_width=True):
                collector.collect_once()
                AlertGenerator(db).evaluate_and_persist(hours=1)
                st.rerun()

        status_label = "Active" if bg_collector.is_running() else "Stopped"
        st.caption(f"Collector Status: **{status_label}** (Cycles: {bg_collector.cycles_completed})")
        if bg_collector.last_error:
            st.error(f"Collector error: {bg_collector.last_error}")

        counts = db.get_summary_counts()
        st.markdown("---")
        st.subheader("Demo & Cloud Preview")
        if st.button("Load Demo Data", use_container_width=True, help="Populate sample traffic, ML anomalies, and alerts for previewing all pages"):
            demo_res = load_demo_dataset(db)
            st.success(
                f"Loaded {demo_res['snapshots_added']} demo snapshots & "
                f"{demo_res['alerts_created']} alerts."
            )
            st.rerun()

        st.markdown("---")
        st.subheader("Database Summary")
        st.caption(
            f"Snapshots: **{counts['snapshots']}**\n\n"
            f"Downloaded: **{format_bytes(counts['total_recv'])}**\n\n"
            f"Uploaded: **{format_bytes(counts['total_sent'])}**\n\n"
            f"Active Alerts: **{counts['unacknowledged_alerts']}**"
        )

    if page == "Overview Dashboard":
        render_overview(db)
    elif page == "Live Monitoring":
        render_live_monitoring(db, collector, bg_collector)
    elif page == "Application Analytics":
        render_application_analytics(db)
    elif page == "Historical Analytics":
        render_historical_analytics(db)
    elif page == "Network Connections":
        render_connections(db)
    elif page == "Anomaly Detection":
        render_anomaly_detection(db)
    elif page == "Security Alerts":
        render_security_alerts(db)
    elif page == "Reports":
        render_reports_page(db)


if __name__ == "__main__":
    main()
