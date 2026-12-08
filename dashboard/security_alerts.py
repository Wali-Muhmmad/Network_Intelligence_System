"""Sections F & G: Anomaly Detection, ML Evaluation, and Explainable Security Alerts."""

import json

import pandas as pd
import streamlit as st

from alerts.alert_generator import AlertGenerator
from config.settings import TIME_WINDOW_HOURS
from dashboard.charts import plot_anomaly_distribution, plot_anomaly_timeline
from database.db_manager import DatabaseManager
from models.model_training import ModelTrainingPipeline


def render_anomaly_detection(db: DatabaseManager) -> None:
    """Section F: ML model training, behavioral clustering, and anomaly visualization."""
    st.header("Anomaly Detection & ML Engine")

    b1, b2, b3 = st.columns(3)
    with b1:
        window_label = st.selectbox("Evaluation Window", list(TIME_WINDOW_HOURS.keys()), index=1, key="anom_window")
    with b2:
        if st.button("Train / Retrain ML Models", type="primary", use_container_width=True):
            pipeline = ModelTrainingPipeline(db)
            result = pipeline.train_from_database(hours=TIME_WINDOW_HOURS[window_label])
            if result["trained"]:
                ev = result["evaluation"]
                st.success(
                    f"Trained Isolation Forest & K-Means on {result['sample_count']} samples "
                    f"(Anomaly Rate: {ev['anomaly_rate_pct']}%, Silhouette: {ev['silhouette_score']})."
                )
                st.session_state["last_ml_eval"] = ev
            else:
                st.warning(result["reason"])
    with b3:
        if st.button("Run Anomaly Scan Now", use_container_width=True):
            generator = AlertGenerator(db)
            scan = generator.evaluate_and_persist(hours=TIME_WINDOW_HOURS[window_label])
            st.success(
                f"Evaluated {scan['evaluated']} app intervals: "
                f"{scan['anomalies_detected']} anomalies logged, {scan['alerts_created']} new alerts created."
            )

    if "last_ml_eval" in st.session_state:
        ev = st.session_state["last_ml_eval"]
        e1, e2, e3, e4 = st.columns(4)
        e1.metric("Samples Trained", ev["sample_count"])
        e2.metric("Detected Rate", f"{ev['anomaly_rate_pct']}%")
        e3.metric("95th Pct Score", ev["score_p95"])
        e4.metric("K-Means Silhouette", ev["silhouette_score"])
        if ev.get("cluster_distribution"):
            st.caption(f"Behavioral Clusters Discovered: {ev['cluster_distribution']}")

    hours = TIME_WINDOW_HOURS[window_label]
    anom_df = db.get_anomalies(hours=hours, limit=500)
    if anom_df.empty:
        st.info(
            "No anomalies recorded in this window yet. Collect monitoring snapshots and click **Run Anomaly Scan Now**."
        )
        return

    c_left, c_right = st.columns(2)
    with c_left:
        st.plotly_chart(plot_anomaly_timeline(anom_df), use_container_width=True)
    with c_right:
        st.plotly_chart(plot_anomaly_distribution(anom_df), use_container_width=True)

    st.subheader("Detected Anomaly Events")
    cols = ["timestamp", "app_name", "pid", "remote_ip", "remote_port", "protocol", "anomaly_score", "severity", "model_name"]
    st.dataframe(anom_df[cols], use_container_width=True, hide_index=True)


def render_security_alerts(db: DatabaseManager) -> None:
    """Section G: Explainable Security Alerts with supporting evidence."""
    st.header("Security Alerts & Explainable Analysis")

    f1, f2, f3 = st.columns(3)
    with f1:
        window_label = st.selectbox("Alert Window", list(TIME_WINDOW_HOURS.keys()), index=1, key="alert_window")
    with f2:
        sev_filter = st.multiselect(
            "Severity",
            options=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
            default=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
        )
    with f3:
        only_unack = st.checkbox("Unacknowledged Only", value=False)

    alerts_df = db.get_alerts(hours=TIME_WINDOW_HOURS[window_label], unacknowledged_only=only_unack, limit=300)
    if alerts_df.empty:
        st.success("No matching security alerts in the selected window.")
        return

    if sev_filter:
        alerts_df = alerts_df[alerts_df["severity"].isin(sev_filter)]

    if alerts_df.empty:
        st.info("No alerts match the active severity filter.")
        return

    for _, row in alerts_df.iterrows():
        alert_id = int(row["id"])
        ack_badge = "Acknowledged" if int(row.get("acknowledged", 0)) == 1 else "Active"
        header = (
            f"[{row['severity']}] {row['title']} — {row['app_name']} "
            f"(Score: {float(row['anomaly_score']):.2f}) • {row['timestamp']} [{ack_badge}]"
        )
        with st.expander(header, expanded=(ack_badge == "Active" and row["severity"] in ("CRITICAL", "HIGH"))):
            col_a, col_b, col_c, col_d = st.columns(4)
            col_a.write(f"**Application:** {row['app_name']}")
            col_b.write(f"**PID:** {row['pid'] if pd.notna(row['pid']) else 'N/A'}")
            col_c.write(f"**Destination:** {row['remote_ip'] or 'N/A'}:{row['port'] if pd.notna(row['port']) else '-'}")
            col_d.write(f"**Protocol:** {row['protocol'] or 'N/A'}")

            st.markdown(f"**Observed Behavior:** {row['observed_behavior']}")
            st.markdown(f"**Why This Was Flagged:** {row['explanation']}")

            raw_ev = row.get("evidence_json")
            if raw_ev:
                try:
                    ev = json.loads(raw_ev) if isinstance(raw_ev, str) else raw_ev
                    contribs = ev.get("contributing_features") or []
                    if contribs:
                        st.markdown("**Top Contributing Features (vs Historical Baseline):**")
                        st.dataframe(pd.DataFrame(contribs), use_container_width=True, hide_index=True)
                    if ev.get("cluster_label"):
                        st.caption(f"Assigned Behavioral Cluster: {ev['cluster_label']}")
                except Exception:
                    pass

            if int(row.get("acknowledged", 0)) == 0:
                if st.button("Acknowledge Alert", key=f"ack_btn_{alert_id}"):
                    db.acknowledge_alert(alert_id)
                    st.rerun()
