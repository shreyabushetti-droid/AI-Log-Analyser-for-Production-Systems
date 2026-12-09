# AI Log Analyser – Live AIOps Dashboard

This version adds a continuously updating live log-analysis experience while preserving the original dashboard background colours and overall UI concept.

## What changed

- Upload `.log` or `.txt` files from the existing dashboard.
- Uploaded files become `logs/active.log` and are monitored continuously.
- The dashboard polls `/api/live-analysis` every second, so new log lines appear without a page refresh.
- The AIOps architecture changes live with the uploaded log volume and incident signals.
- Removed the Detection Parameters section completely.
- KPI cards are clickable and open detailed explanations for:
  - Total Logs
  - Normal
  - AI Anomalies
  - Warnings
  - Critical
  - System Health
- KPI explanations are regenerated from the current uploaded log stream.
- Added a live severity doughnut chart.
- Added a live activity trend graph for total logs, anomalies and errors.
- Redesigned AI Anomaly Detection Results, Recent Incidents and Incident Management tables with a more readable font, badges, spacing and responsive table containers.
- Redesigned AI Incident Summary, Root Cause Analysis and AI Recommendations as attractive insight cards.
- Architecture modules show current live counts and can be clicked for data-aware explanations.
- Incident creation is deduplicated so frontend polling does not create an incident every second.
- Critical now means `CRITICAL` log level; `ERROR` is tracked separately.
- The anomaly engine remains local: CountVectorizer + IsolationForest, with rule-based root-cause and recommendation generation.
- No external AI API key is required.

## Live data flow

```text
Upload .log/.txt
      |
      v
logs/active.log
      |
      v
Background watcher (1 sec)
      |
      +--> Log parser
      +--> CountVectorizer + IsolationForest
      +--> Root cause analysis
      +--> Incident summary
      +--> Recommendations
      +--> Incident storage
      |
      v
/api/live-analysis
      |
      v
Existing dashboard UI
  KPIs / architecture / charts /
  AI cards / result tables / incidents
```

## Run on Windows with Python 3.12

```powershell
cd AI_Log_Analyser_Phase2
python -m venv venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\venv\Scripts\Activate.ps1
python -m pip install --upgrade pip setuptools wheel
pip install -r requirements.txt
python app.py
```

Open:

```text
http://127.0.0.1:5000
```

## Live test

1. Upload a `.log` or `.txt` file through the dashboard.
2. Keep the dashboard open.
3. Open `logs/active.log` in VS Code.
4. Append new lines and save.
5. Within about one second the KPIs, architecture, charts, AI cards, result table and incident tables will update.

Example:

```text
2026-08-26 14:00:01 INFO Application started
2026-08-26 14:00:02 WARNING High memory usage detected
2026-08-26 14:00:03 ERROR Database connection failed
2026-08-26 14:00:04 CRITICAL Service unavailable
```

## Important files

- `app.py` – Flask routes, live analysis, watcher, metrics, trend generation and incident orchestration.
- `log_parser.py` – log parsing.
- `model.py` – anomaly detection.
- `database.py` – SQLite incident persistence.
- `templates/index.html` – dashboard and live frontend logic.
- `templates/incidents.html` – full incident-management page.
- `static/style.css` – visual enhancements; original background colours are preserved.
- `logs/active.log` – active stream.
- `logs/sample.log` – sample input.
