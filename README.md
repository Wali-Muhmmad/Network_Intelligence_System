# AI-Powered Laptop Network Intelligence & Anomaly Detection System

An intelligent, modular Python network monitoring, data-mining, and machine-learning analytics system built with **psutil**, **SQLite**, **Scikit-learn**, **Plotly**, and **Streamlit**.

It observes real-time laptop network traffic, attributes bandwidth across active applications, discovers hourly/daily usage patterns, detects anomalous behavior using an **Isolation Forest + Statistical Z-Score** ensemble with **K-Means** behavioral clustering, and produces **explainable security alerts** and exportable reports.

> For a deep dive into every module, database table, ML feature, and internal pipeline, see [docs/ARCHITECTURE_AND_GUIDE.md](docs/ARCHITECTURE_AND_GUIDE.md).

---

## Key Features

- **Live Network Monitoring**: Real-time download/upload throughput (`bps`), byte & packet deltas, and per-interface statistics via `psutil`, with background daemon polling or single-shot capture.
- **Application-Wise Bandwidth Tracking**: Resolves process IDs (`PID`) to friendly application names and attributes interval interface traffic using connection-weighted heuristics.
- **Active Connection Explorer**: Inspects TCP/UDP local and remote endpoints, ports, connection states, and public vs. private IP classification.
- **Historical Analytics & Pattern Mining**: Time-window filtering (`1 Hour`, `24 Hours`, `7 Days`, `30 Days`, `90 Days`), UTC hourly/daily usage profiles, peak/quiet hour detection, repeated destination mining, and usage shift tracking.
- **ML Anomaly Detection & Clustering**:
  - **Isolation Forest** (`scikit-learn`) + **Statistical Z-Score** ensemble scoring normalized to `[0, 1]`.
  - **K-Means Clustering** for grouping application intervals into behavioral clusters.
  - Automated model training, silhouette evaluation, and artifact persistence.
- **Explainable Security Alerts**: Structured explanations answering *What happened*, *When*, *Which app*, *Which destination*, *Why it was flagged*, and *Top contributing features vs. historical baseline*, with alert deduplication and acknowledgment.
- **Interactive Reports & Exports**: Generate and download **Markdown (`.md`)** and **JSON (`.json`)** network intelligence summaries directly from the dashboard.
- **Cloud-Ready Demo Mode**: Includes a one-click **Load Demo Data** button in the sidebar so cloud deployments (such as Streamlit Community Cloud) can preview populated analytics, anomalies, and alerts immediately.

---

## Dashboard Sections

| Section | Module | Purpose |
|---|---|---|
| **Overview Dashboard** | `dashboard/overview.py` | Top-level KPIs, throughput chart, protocol donut, top apps, recent alerts |
| **Live Monitoring** | `dashboard/live_monitoring.py` | Live polling controls, 3s auto-refresh fragment, active apps & NIC stats |
| **Application Analytics** | `dashboard/application_analytics.py` | Top-N app rankings, multi-app bandwidth timeline, breakdown table |
| **Historical Analytics** | `dashboard/historical_analytics.py` | Windowed trends, hourly/daily profiles, mined patterns & baselines |
| **Network Connections** | `dashboard/connections.py` | Protocol mix, external vs. local timeline, searchable socket table |
| **Anomaly Detection** | `dashboard/security_alerts.py` | Train/retrain ML models, run scans, inspect anomaly timeline & distribution |
| **Security Alerts** | `dashboard/security_alerts.py` | Filterable alert cards with feature deviation evidence & acknowledgment |
| **Reports** | `app.py` / `reports/report_generator.py` | Interactive Markdown & JSON report preview, download, and local save |

---

## Project Structure

```text
Network_Intelligence_System/
├── app.py                              # Main Streamlit entry point
├── requirements.txt                    # Python dependencies
├── README.md                           # Project overview & quick start
├── .gitignore                          # Excludes .venv, local DBs, and model binaries
├── docs/
│   └── ARCHITECTURE_AND_GUIDE.md       # Technical architecture & module reference
├── config/
│   └── settings.py                     # Paths, polling, ML & severity thresholds
├── monitoring/
│   ├── network_monitor.py              # System & per-NIC counters (psutil)
│   ├── process_monitor.py              # PID resolution & traffic attribution
│   ├── connection_monitor.py           # Active TCP/UDP sockets & public IP check
│   └── traffic_collector.py            # Collector orchestrator, daemon & CLI
├── processing/
│   ├── data_cleaning.py                # Timestamp & byte formatting/cleaning
│   ├── feature_extraction.py           # 14 app features & 16 traffic features
│   └── data_preprocessing.py           # StandardScaler preprocessing pipeline
├── analytics/
│   ├── usage_analysis.py               # Summary KPIs, NIC & protocol summaries
│   ├── application_analysis.py         # App ranking & resampled timelines
│   ├── historical_analysis.py          # Windowed series, hourly & daily profiles
│   └── pattern_mining.py               # Peak hours, frequent apps, baselines
├── models/
│   ├── anomaly_detection.py            # Isolation Forest + Z-score ensemble
│   ├── clustering.py                   # K-Means behavioral clustering
│   ├── model_training.py               # End-to-end training & .pkl persistence
│   └── model_evaluation.py             # Silhouette & supervised/unsupervised eval
├── alerts/
│   ├── alert_generator.py              # Scoring, deduplication & DB persistence
│   └── explanation_engine.py           # Human-readable anomaly explanations
├── database/
│   ├── schema.py                       # 6 indexed SQLite tables
│   ├── db_manager.py                   # Thread-safe SQLite WAL manager
│   └── demo_data.py                    # Realistic demo dataset generator
├── dashboard/
│   ├── charts.py                       # Reusable Plotly visualizations
│   ├── overview.py                     # Overview view
│   ├── live_monitoring.py              # Live Monitoring view
│   ├── application_analytics.py        # Application Analytics view
│   ├── historical_analytics.py         # Historical Analytics view
│   ├── connections.py                  # Network Connections view
│   └── security_alerts.py              # Anomaly Detection & Security Alerts views
├── reports/
│   └── report_generator.py             # Markdown & JSON report builder
└── tests/
    ├── test_database.py                # Database CRUD & retention tests
    ├── test_monitoring.py              # Network, connection & process tests
    ├── test_analytics_and_ml.py        # End-to-end ML, alert & report tests
    └── test_dashboard.py               # Streamlit AppTest smoke tests
```

---

## Quick Start (Local)

### 1. Clone & Set Up Virtual Environment
```bash
git clone https://github.com/Wali-Muhmmad/Network_Intelligence_System.git
cd Network_Intelligence_System

python -m venv .venv
# Windows (PowerShell)
.\.venv\Scripts\Activate.ps1
# macOS / Linux
source .venv/bin/activate

pip install -r requirements.txt
```

### 2. Run the Streamlit Dashboard
```bash
streamlit run app.py
```
Once open:
- Click **Start Monitor** or **Single Poll** in the sidebar to capture live network activity from your machine.
- Or click **Load Demo Data** in the sidebar to populate sample telemetry, trained ML models, anomalies, and security alerts immediately.

### 3. (Optional) Run Standalone Background Collector
```bash
python -m monitoring.traffic_collector --interval 2.0
```

### 4. Run Tests
```bash
pytest -v
```

---

## Deploying to Streamlit Community Cloud

1. Push this repository to GitHub (make sure `app.py` and `requirements.txt` are at the repository root).
2. Go to [share.streamlit.io](https://share.streamlit.io/) and click **Create app** / **New app**.
3. Select repository `Wali-Muhmmad/Network_Intelligence_System`, branch `main`, and main file path `app.py`.
4. Click **Deploy!**.
5. Once live, use **Load Demo Data** in the sidebar to explore full historical charts, anomaly detection, and explainable security alerts in the cloud container.

---

## Technical Limitations & Privacy

- **OS Permissions**: On Windows and Linux, unprivileged `psutil` calls may not expose raw per-socket byte counters or protected system PIDs; bandwidth is attributed via connection-weighted interface deltas.
- **Metadata Only**: The system inspects network metadata (byte/packet counts, IPs, ports, protocols, PIDs) and never inspects encrypted HTTPS payloads, passwords, or private message contents.
- **Anomaly != Confirmed Malware**: Flagged events indicate statistical or ML deviations from historical baselines and are presented with supporting evidence for human review.
