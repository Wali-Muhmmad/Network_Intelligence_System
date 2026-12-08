"""Explainable anomaly analysis engine turning ML scores into clear human explanations."""

from typing import Any, Dict, List, Optional

from processing.data_cleaning import format_bytes

FEATURE_LABELS: Dict[str, str] = {
    "bytes_sent": "Outbound Data Sent",
    "bytes_recv": "Inbound Data Received",
    "total_bytes": "Total Traffic Volume",
    "upload_ratio": "Upload-to-Total Ratio",
    "active_connections": "Active Socket Connections",
    "unique_remote_ips": "Unique Remote Destinations",
    "external_conn_ratio": "External Destination Share",
    "tcp_ratio": "TCP Connection Share",
    "udp_ratio": "UDP Connection Share",
    "hour_of_day": "Hour of Activity",
    "is_night_hour": "Late-Night Activity Flag",
    "app_sent_zscore": "Outbound Volume Deviation (Z-score)",
    "app_recv_zscore": "Inbound Volume Deviation (Z-score)",
    "app_conn_zscore": "Connection Count Deviation (Z-score)",
}


def explain_anomaly(
    observation: Dict[str, Any],
    score_row: Dict[str, Any],
    cluster_info: Optional[Dict[str, Any]] = None,
    is_new_destination: bool = False,
) -> Dict[str, Any]:
    """Generate structured answers to What, When, Who, Where, Why, and Baseline Diff."""
    app_name = str(observation.get("app_name", "unknown"))
    pid = observation.get("pid")
    timestamp = str(observation.get("timestamp", ""))
    remote_ip = observation.get("sample_remote_ip") or observation.get("remote_ip")
    remote_port = observation.get("sample_remote_port") or observation.get("remote_port")
    protocol = observation.get("sample_protocol") or observation.get("protocol") or "TCP"

    bytes_sent = int(observation.get("bytes_sent", 0))
    bytes_recv = int(observation.get("bytes_recv", 0))
    conns = int(observation.get("active_connections", 0))
    upload_ratio = float(observation.get("upload_ratio", 0.0))
    anomaly_score = float(score_row.get("anomaly_score", 0.0))
    severity = str(score_row.get("severity", "LOW"))
    top_features: List[Dict[str, Any]] = list(score_row.get("top_features") or [])

    reasons: List[str] = []
    title = "Unusual Network Activity Detected"

    sent_z = float(observation.get("app_sent_zscore", 0.0))
    recv_z = float(observation.get("app_recv_zscore", 0.0))
    conn_z = float(observation.get("app_conn_zscore", 0.0))

    if sent_z >= 2.0 or upload_ratio >= 0.70 and bytes_sent > 10_000:
        title = "Unusual Outbound Network Traffic"
        reasons.append(
            f"{app_name} transmitted {format_bytes(bytes_sent)} outbound "
            f"(upload ratio {upload_ratio:.0%}, Z={sent_z:.2f} vs historical baseline)."
        )
    if recv_z >= 2.0:
        if title == "Unusual Network Activity Detected":
            title = "Unusual Inbound Bandwidth Spike"
        reasons.append(
            f"{app_name} received {format_bytes(bytes_recv)} inbound "
            f"(Z={recv_z:.2f} above its typical interval baseline)."
        )
    if conn_z >= 2.0 or conns >= 25:
        reasons.append(
            f"Opened {conns} active connections across {int(observation.get('unique_remote_ips', 0))} "
            f"unique remote IPs (Z={conn_z:.2f})."
        )
    if is_new_destination and remote_ip:
        reasons.append(
            f"Communicated with remote destination {remote_ip}"
            + (f":{remote_port}" if remote_port else "")
            + f" ({protocol}), which was not previously observed in collected history."
        )
    if float(observation.get("is_night_hour", 0.0)) >= 1.0:
        reasons.append("Activity occurred during late-night hours (00:00–05:59 UTC).")

    if not reasons:
        reasons.append(
            f"Multivariate Isolation Forest + statistical detector scored {app_name} at "
            f"{anomaly_score:.2f} ({severity}) relative to normal traffic patterns."
        )

    feature_breakdown: List[Dict[str, Any]] = []
    for item in top_features[:4]:
        feat_key = item.get("feature", "")
        feature_breakdown.append(
            {
                "feature": FEATURE_LABELS.get(feat_key, feat_key),
                "raw_feature": feat_key,
                "observed": item.get("observed"),
                "baseline_median": item.get("baseline_median"),
                "z_deviation": item.get("z_deviation"),
            }
        )

    cluster_label = cluster_info.get("cluster_label") if cluster_info else None
    cluster_sentence = (
        f" Behavior clustered into '{cluster_label}'." if cluster_label else ""
    )

    observed_behavior = " ".join(reasons)
    explanation_text = (
        f"{app_name} (PID {pid if pid is not None else 'N/A'}) exhibited an anomaly score of "
        f"{anomaly_score:.2f} ({severity}) at {timestamp}. {observed_behavior}{cluster_sentence} "
        "Note: Anomaly detection highlights statistical deviation from historical baselines for "
        "investigation and does not by itself confirm malicious software."
    )

    return {
        "title": title,
        "what_happened": observed_behavior,
        "when": timestamp,
        "application": app_name,
        "pid": pid,
        "destination": {
            "remote_ip": remote_ip,
            "remote_port": remote_port,
            "protocol": protocol,
            "is_new_destination": is_new_destination,
        },
        "contributing_features": feature_breakdown,
        "cluster_label": cluster_label,
        "observed_behavior": observed_behavior,
        "explanation": explanation_text,
    }
