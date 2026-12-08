"""Centralized configuration settings for the Network Intelligence System."""

from pathlib import Path
from typing import Dict

# Base paths
BASE_DIR: Path = Path(__file__).resolve().parent.parent
DATA_DIR: Path = BASE_DIR / "data"
MODELS_DIR: Path = DATA_DIR / "models"
DB_PATH: Path = DATA_DIR / "network_intelligence.db"
REPORTS_DIR: Path = DATA_DIR / "reports"

# Ensure data directories exist at import time when needed
for _dir in (DATA_DIR, MODELS_DIR, REPORTS_DIR):
    _dir.mkdir(parents=True, exist_ok=True)

# Monitoring configuration
DEFAULT_POLL_INTERVAL_SECONDS: float = 2.0
MAX_CONNECTION_ROWS_PER_SNAPSHOT: int = 300
RETENTION_DAYS: int = 90
ENABLE_REVERSE_DNS: bool = False  # Keep disabled by default to avoid blocking UI

# Time windows supported by historical analytics (labels -> hours)
TIME_WINDOW_HOURS: Dict[str, int] = {
    "Last 1 Hour": 1,
    "Last 24 Hours": 24,
    "Last 7 Days": 24 * 7,
    "Last 30 Days": 24 * 30,
    "Last 90 Days": 24 * 90,
}

# Machine learning & anomaly detection settings
MIN_SAMPLES_FOR_ML: int = 20
ISOLATION_FOREST_CONTAMINATION: float = 0.05
KMEANS_N_CLUSTERS: int = 4
ZSCORE_THRESHOLD: float = 3.0
RANDOM_STATE: int = 42

# Alert severity thresholds (normalized anomaly score in [0, 1])
SEVERITY_THRESHOLDS: Dict[str, float] = {
    "CRITICAL": 0.85,
    "HIGH": 0.70,
    "MEDIUM": 0.50,
    "LOW": 0.30,
}

# Dashboard defaults
APP_TITLE: str = "AI-Powered Laptop Network Intelligence & Anomaly Detection"
APP_ICON: str = "🛡️"
DEFAULT_TOP_APPS: int = 10
LIVE_REFRESH_SECONDS: int = 3
