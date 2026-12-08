"""Tests for network, connection, and process monitoring modules."""

from database.db_manager import DatabaseManager
from monitoring.connection_monitor import is_external_ip
from monitoring.process_monitor import ProcessMonitor, normalize_app_name
from monitoring.traffic_collector import TrafficCollector


def test_is_external_ip_classification():
    assert is_external_ip("8.8.8.8") is True
    assert is_external_ip("1.1.1.1") is True
    assert is_external_ip("192.168.1.10") is False
    assert is_external_ip("10.0.0.5") is False
    assert is_external_ip("127.0.0.1") is False
    assert is_external_ip("::1") is False
    assert is_external_ip("fe80::1%12") is False
    assert is_external_ip(None) is False
    assert is_external_ip("not-an-ip") is False


def test_normalize_app_name():
    assert normalize_app_name("chrome.exe") == "Google Chrome"
    assert normalize_app_name("Code.exe") == "Visual Studio Code"
    assert normalize_app_name("custom_tool.exe") == "custom_tool"
    assert normalize_app_name(None, pid=4) == "System"


def test_process_monitor_byte_attribution_preserves_totals():
    pm = ProcessMonitor()
    connections = [
        {
            "pid": 1001,
            "app_name": "AppA",
            "protocol": "TCP",
            "local_ip": "192.168.1.2",
            "local_port": 50001,
            "remote_ip": "93.184.216.34",
            "remote_port": 443,
            "status": "ESTABLISHED",
            "is_external": True,
        },
        {
            "pid": 1002,
            "app_name": "AppB",
            "protocol": "TCP",
            "local_ip": "192.168.1.2",
            "local_port": 50002,
            "remote_ip": "127.0.0.1",
            "remote_port": 8080,
            "status": "LISTEN",
            "is_external": False,
        },
    ]
    apps = pm.sample(connections=connections, bytes_sent_delta=10_000, bytes_recv_delta=50_000)
    assert len(apps) == 2
    assert sum(a["bytes_sent"] for a in apps) == 10_000
    assert sum(a["bytes_recv"] for a in apps) == 50_000


def test_traffic_collector_collect_once_persists_real_snapshot(tmp_path):
    db = DatabaseManager(db_path=tmp_path / "live_test.db")
    collector = TrafficCollector(db_manager=db)
    result = collector.collect_once()

    assert "snapshot" in result
    assert result["snapshot"]["download_bps"] >= 0.0
    assert result["snapshot"]["upload_bps"] >= 0.0
    counts = db.get_summary_counts()
    assert counts["snapshots"] == 1
