# Architecture & Technical Reference Guide

This document describes the implemented modules, data pipeline, database schema, machine learning models, explainability engine, and deployment setup for the **AI-Powered Laptop Network Intelligence & Anomaly Detection System**.

---

## 1. End-to-End Data Flow

```text
Host OS (psutil) / Demo Seeder
  ├── NetworkMonitor.sample()      ──► System throughput & per-NIC deltas
  ├── ConnectionMonitor.sample()   ──► Active TCP/UDP sockets & external IP check
  └── ProcessMonitor.sample()      ──► Connection-weighted per-app byte attribution
          │
          ▼
  TrafficCollector.collect_once()
          │
          ▼
  DatabaseManager (SQLite + WAL)
    ├── traffic_snapshots
    ├── interface_stats
    ├── app_usage
    └── connections
          │
          ├──► Analytics & Pattern Mining (usage, app rankings, hourly/daily, baselines)
          ├──► Feature Extraction (14 app features / 16 system features)
          ├──► ML Engine (IsolationForest + StandardScaler + KMeans)
          ├──► Alert & Explanation Engine (Severity + Z-score feature attributions)
          ├──► ReportGenerator (Markdown & JSON exports)
          └──► Streamlit + Plotly Dashboard (8 interactive sections)
```

---

## 2. Module Breakdown

### `config/settings.py`
Central configuration constants:
- Paths: `BASE_DIR`, `DATA_DIR`, `MODELS_DIR`, `DB_PATH` (`data/network_intelligence.db`), `REPORTS_DIR` (`data/reports`).
- Monitoring defaults: `DEFAULT_POLL_INTERVAL_SECONDS = 2.0`, `MAX_CONNECTION_ROWS_PER_SNAPSHOT = 300`, `RETENTION_DAYS = 90`, `ENABLE_REVERSE_DNS = False`.
- Supported windows (`TIME_WINDOW_HOURS`): `Last 1 Hour`, `Last 24 Hours`, `Last 7 Days`, `Last 30 Days`, `Last 90 Days`.
- ML hyperparameters: `MIN_SAMPLES_FOR_ML = 20`, `ISOLATION_FOREST_CONTAMINATION = 0.05`, `KMEANS_N_CLUSTERS = 4`, `ZSCORE_THRESHOLD = 3.0`, `RANDOM_STATE = 42`.
- Severity thresholds (`SEVERITY_THRESHOLDS`): `CRITICAL >= 0.85`, `HIGH >= 0.70`, `MEDIUM >= 0.50`, `LOW >= 0.30`.

### `monitoring/`
- `network_monitor.py` (`NetworkMonitor`): Uses `psutil.net_io_counters(pernic=True)` and `psutil.net_if_stats()` to compute elapsed download/upload `bps`, byte deltas, packet deltas, and active non-loopback primary interface.
- `connection_monitor.py` (`ConnectionMonitor`, `is_external_ip`): Inspects active INET TCP/UDP sockets via `psutil.net_connections(kind="inet")`, classifies routable public IPs vs private/loopback/link-local/multicast, and prioritizes external `ESTABLISHED` connections.
- `process_monitor.py` (`ProcessMonitor`, `normalize_app_name`): Resolves PIDs to friendly application names (`FRIENDLY_APP_NAMES` mapping + `.exe` cleanup) and distributes interval interface byte deltas across active network processes using connection & I/O activity weights (`connection_weighted`).
- `traffic_collector.py` (`TrafficCollector`, `BackgroundCollector`): Orchestrates single-shot snapshots, daemon-thread background polling, and a standalone CLI (`python -m monitoring.traffic_collector --interval 2.0`).

### `database/`
- `schema.py`: Defines 6 indexed SQLite tables: `traffic_snapshots`, `interface_stats`, `app_usage`, `connections`, `anomalies`, and `alerts`.
- `db_manager.py` (`DatabaseManager`): Thread-safe (`threading.RLock`) SQLite access using WAL mode (`PRAGMA journal_mode=WAL`), environment variable override (`NET_INTEL_DB_PATH`), windowed queries, retention pruning, and alert acknowledgment.
- `demo_data.py` (`load_demo_dataset`): Generates 48 intervals (12 hours) of realistic multi-app traffic including controlled outbound/inbound spikes, trains the ML models, and triggers explainable alerts for instant cloud previewing.

### `processing/`
- `data_cleaning.py`: Normalization and formatting utilities (`format_bytes`, `format_bps`, `safe_zscore`, timestamp parsing).
- `feature_extraction.py`:
  - `extract_app_features`: 14 features (`APP_FEATURE_COLUMNS`) including `bytes_sent`, `bytes_recv`, `total_bytes`, `upload_ratio`, `active_connections`, `unique_remote_ips`, `external_conn_ratio`, `tcp_ratio`, `udp_ratio`, `hour_of_day`, `is_night_hour`, `app_sent_zscore`, `app_recv_zscore`, `app_conn_zscore`.
  - `extract_traffic_features`: 16 system-level features (`TRAFFIC_FEATURE_COLUMNS`).
- `data_preprocessing.py` (`FeaturePreprocessor`): `StandardScaler`-backed preprocessing pipeline.

### `analytics/`
- `usage_analysis.py`: Computes summary metrics (`compute_usage_summary`), protocol breakdown, and NIC aggregation.
- `application_analysis.py`: Ranks top applications (`rank_applications`) and resampled app timelines (`build_application_timeline`).
- `historical_analysis.py`: Resamples traffic series (`build_historical_series`) and computes UTC hourly & daily profiles (`build_hourly_and_daily_profiles`).
- `pattern_mining.py` (`mine_network_patterns`): Discovers peak/quiet hours, frequently active apps, repeated remote destinations, per-app statistical baselines, and recent-vs-early traffic shifts.

### `models/`
- `anomaly_detection.py` (`AnomalyDetector`): Ensemble combining `IsolationForest` (`n_estimators=150`) and statistical Z-score deviation (`0.65 * iforest + 0.35 * stat_score`), outputting normalized scores in `[0, 1]`, severity levels, and top-4 contributing features per event.
- `clustering.py` (`BehaviorClusterer`): `KMeans` behavioral clustering (`KMEANS_N_CLUSTERS = 4`) grouping traffic intervals into interpretable profiles.
- `model_training.py` (`ModelTrainingPipeline`): End-to-end training & persistence to `data/models/anomaly_detector.pkl` and `data/models/behavior_clusterer.pkl`.
- `model_evaluation.py`: Computes unsupervised metrics (anomaly rate, 95th-percentile score, K-Means silhouette score) and optional supervised precision/recall/F1 (`evaluate_against_labels`).

### `alerts/`
- `explanation_engine.py` (`explain_anomaly`): Converts anomaly scores and feature deviations into structured explanations answering **What**, **When**, **Who**, **Where**, **Why**, and **Baseline Difference**.
- `alert_generator.py` (`AlertGenerator`): Scores recent intervals, checks previously seen remote IPs, deduplicates alerts within `cooldown_minutes`, and persists anomalies and alerts to SQLite.

### `dashboard/` & `app.py`
Eight Streamlit views powered by Plotly builders in `dashboard/charts.py`:
1. **Overview Dashboard** (`overview.py`)
2. **Live Monitoring** (`live_monitoring.py`, with `@st.fragment(run_every="3s")` auto-refresh)
3. **Application Analytics** (`application_analytics.py`)
4. **Historical Analytics** (`historical_analytics.py`)
5. **Network Connections** (`connections.py`)
6. **Anomaly Detection** (`security_alerts.py`)
7. **Security Alerts** (`security_alerts.py`)
8. **Reports** (`app.py` + `reports/report_generator.py`)

---

## 3. Running & Deployment Notes

### Local Execution (Windows / macOS / Linux)
```bash
python -m venv .venv
.venv\Scripts\activate      # Windows
pip install -r requirements.txt
streamlit run app.py
```

### Standalone Background Collector CLI
```bash
python -m monitoring.traffic_collector --interval 2.0
```

### Streamlit Community Cloud Notes
- Main entry file: `app.py`
- Dependency manifest: `requirements.txt`
- Local SQLite databases (`data/*.db`) and trained binaries (`data/models/`) are excluded via `.gitignore` so sensitive host data is never pushed to GitHub.
- On Streamlit Community Cloud, click **Load Demo Data** in the sidebar to populate sample telemetry, trained ML models, anomalies, and alerts immediately, or click **Single Poll** / **Start Monitor** to inspect live container interface metrics.
