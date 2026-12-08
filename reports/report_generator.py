"""Generates Markdown, CSV, and JSON network intelligence & anomaly reports."""

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Dict, Optional

from analytics.application_analysis import rank_applications
from analytics.pattern_mining import mine_network_patterns
from analytics.usage_analysis import compute_protocol_distribution, compute_usage_summary
from config.settings import REPORTS_DIR, TIME_WINDOW_HOURS
from database.db_manager import DatabaseManager
from processing.data_cleaning import format_bps, format_bytes


class ReportGenerator:
    """Builds exportable summaries of historical usage, apps, anomalies, and alerts."""

    def __init__(self, db_manager: Optional[DatabaseManager] = None) -> None:
        self.db = db_manager or DatabaseManager()

    def build_report_payload(self, window_label: str = "Last 24 Hours") -> Dict[str, Any]:
        """Collect structured analytics, app rankings, patterns, anomalies, and alerts."""
        hours = TIME_WINDOW_HOURS.get(window_label, 24)
        traffic_df = self.db.get_traffic_snapshots(hours=hours)
        app_df = self.db.get_app_usage(hours=hours)
        conn_df = self.db.get_connections(hours=hours, limit=5000)
        anom_df = self.db.get_anomalies(hours=hours, limit=200)
        alert_df = self.db.get_alerts(hours=hours, limit=200)

        usage_summary = compute_usage_summary(traffic_df)
        top_apps = rank_applications(app_df, top_n=15)
        protocols = compute_protocol_distribution(conn_df)
        patterns = mine_network_patterns(traffic_df, app_df, conn_df)

        return {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "window_label": window_label,
            "hours": hours,
            "usage_summary": usage_summary,
            "top_applications": top_apps.to_dict(orient="records"),
            "protocol_distribution": protocols.to_dict(orient="records"),
            "patterns": {
                "peak_hours": patterns["peak_hours"],
                "quiet_hours": patterns["quiet_hours"],
                "usage_shift_pct": patterns["usage_shift_pct"],
            },
            "anomaly_count": int(len(anom_df)),
            "alert_count": int(len(alert_df)),
            "recent_alerts": (
                alert_df[
                    ["timestamp", "severity", "title", "app_name", "remote_ip", "anomaly_score", "observed_behavior"]
                ].to_dict(orient="records")
                if not alert_df.empty
                else []
            ),
        }

    def generate_markdown_report(self, window_label: str = "Last 24 Hours") -> str:
        """Render a human-readable Markdown network intelligence report."""
        payload = self.build_report_payload(window_label=window_label)
        s = payload["usage_summary"]
        lines = [
            f"# Network Intelligence Report ({window_label})",
            "",
            f"Generated at: `{payload['generated_at']}`",
            "",
            "## 1. Traffic Overview",
            f"- **Snapshots Recorded:** {s['snapshot_count']}",
            f"- **Total Downloaded:** {format_bytes(s['total_recv_bytes'])}",
            f"- **Total Uploaded:** {format_bytes(s['total_sent_bytes'])}",
            f"- **Total Data Consumed:** {format_bytes(s['total_bytes'])}",
            f"- **Average Download / Upload Speed:** {format_bps(s['avg_download_bps'])} / {format_bps(s['avg_upload_bps'])}",
            f"- **Peak Download / Upload Speed:** {format_bps(s['peak_download_bps'])} / {format_bps(s['peak_upload_bps'])}",
            "",
            "## 2. Usage Patterns",
            f"- **Peak Hours (UTC):** {payload['patterns']['peak_hours'] or 'Insufficient data'}",
            f"- **Quiet Hours (UTC):** {payload['patterns']['quiet_hours'] or 'Insufficient data'}",
            f"- **Recent Usage Shift:** {payload['patterns']['usage_shift_pct']}%",
            "",
            "## 3. Top Applications",
        ]

        if payload["top_applications"]:
            lines.append("| Application | Downloaded | Uploaded | Total | Share | Avg Connections |")
            lines.append("|---|---|---|---|---|---|")
            for row in payload["top_applications"]:
                lines.append(
                    f"| {row['app_name']} | {format_bytes(row['bytes_recv'])} | "
                    f"{format_bytes(row['bytes_sent'])} | {format_bytes(row['total_bytes'])} | "
                    f"{row['share_pct']}% | {row['avg_connections']} |"
                )
        else:
            lines.append("_No application usage records in this window._")

        lines.extend(
            [
                "",
                "## 4. Anomaly & Security Alerts Summary",
                f"- **Anomalies Detected:** {payload['anomaly_count']}",
                f"- **Alerts Generated:** {payload['alert_count']}",
                "",
            ]
        )

        if payload["recent_alerts"]:
            for alert in payload["recent_alerts"][:15]:
                lines.append(
                    f"- **[{alert['severity']}] {alert['title']}** — `{alert['app_name']}` "
                    f"(Score: {alert['anomaly_score']:.2f}, Remote: `{alert['remote_ip'] or 'N/A'}`) "
                    f"at `{alert['timestamp']}`: {alert['observed_behavior']}"
                )
        else:
            lines.append("_No security alerts triggered in this window._")

        return "\n".join(lines)

    def generate_json_report(self, window_label: str = "Last 24 Hours") -> str:
        """Render the structured report payload as formatted JSON."""
        return json.dumps(self.build_report_payload(window_label=window_label), indent=2, default=str)

    def save_report(self, content: str, filename: str) -> Path:
        """Save generated report content inside `data/reports/`."""
        REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        out_path = REPORTS_DIR / filename
        out_path.write_text(content, encoding="utf-8")
        return out_path
