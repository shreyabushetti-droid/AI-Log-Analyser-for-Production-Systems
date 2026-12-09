from flask import (
    Flask,
    render_template,
    request,
    jsonify,
    redirect,
    url_for,
    Response
)

from werkzeug.utils import secure_filename

from pathlib import Path
from collections import Counter
from datetime import datetime
import hashlib
import csv
import io
import threading
import time
import random
import json
import subprocess

from log_parser import parse_log_file
from model import (
    detect_anomalies,
    build_root_cause,
    build_recommendations,
    build_incident_summary,
    recurring_problems
)

from database import (
    initialize_database,
    create_incident,
    get_incidents,
    get_incident,
    update_incident_status
)


app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent

LOG_DIR = BASE_DIR / "logs"

LOG_DIR.mkdir(
    parents=True,
    exist_ok=True
)

ACTIVE_LOG = LOG_DIR / "active.log"

POLL_INTERVAL = 1


_live_lock = threading.Lock()

_live_state = {
    "last_signature": None,
    "last_analysis": None,
    "last_count": 0,
    "demo_mode": False,
}



# ---------------------------------------------------------------------------
# WINDOWS EVENT LOG LIVE COLLECTOR
# ---------------------------------------------------------------------------
# New Windows Application/System events are appended to active.log.
# The existing parser -> AI -> incident -> dashboard pipeline then processes
# them automatically.
# ---------------------------------------------------------------------------

_windows_collector_running = False
_windows_collector_thread = None

WINDOWS_EVENT_LOGS = [
    "Application",
    "System",
]

WINDOWS_COLLECT_INTERVAL = 3

_windows_last_record_ids = {
    "Application": 0,
    "System": 0,
}


def _run_powershell(command):
    """Run a PowerShell command and return stdout."""
    try:
        result = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                command,
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )

        if result.returncode != 0:
            print(
                "Windows Event Log PowerShell error:",
                result.stderr.strip(),
            )
            return ""

        return result.stdout.strip()

    except Exception as exc:
        print("Windows Event Log collector error:", exc)
        return ""


def _get_windows_events(log_name, max_events=50):
    """Read recent Windows Event Viewer records as JSON."""
    command = f"""
Get-WinEvent -LogName '{log_name}' -MaxEvents {max_events} |
Select-Object TimeCreated, LevelDisplayName, Id, RecordId, ProviderName, Message |
ConvertTo-Json -Compress
"""

    output = _run_powershell(command)

    if not output:
        return []

    try:
        data = json.loads(output)

        if isinstance(data, dict):
            data = [data]

        return data

    except Exception as exc:
        print(
            f"Could not parse Windows {log_name} events:",
            exc,
        )
        return []


def _windows_level_to_app_level(level):
    """Map Windows Event Viewer levels to this project's log levels."""
    value = str(level or "").strip().lower()

    if "critical" in value:
        return "CRITICAL"

    if "error" in value:
        return "ERROR"

    if "warning" in value or "warn" in value:
        return "WARNING"

    return "INFO"


def _normalize_windows_timestamp(value):
    """Convert a Windows/PowerShell timestamp to the app format."""
    if not value:
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    value = str(value).strip().replace("T", " ")

    if "." in value:
        value = value.split(".", 1)[0]

    if value.endswith("Z"):
        value = value[:-1]

    return value


def _windows_event_to_log_line(event, log_name):
    """Convert one Windows event into a line understood by log_parser.py."""
    timestamp = _normalize_windows_timestamp(
        event.get("TimeCreated")
    )

    level = _windows_level_to_app_level(
        event.get("LevelDisplayName")
    )

    provider = str(
        event.get("ProviderName") or "Windows"
    ).strip()

    event_id = event.get("Id", "")

    message = str(
        event.get("Message") or "Windows event detected"
    )

    message = (
        message
        .replace("\r", " ")
        .replace("\n", " ")
        .strip()
    )

    if len(message) > 1200:
        message = message[:1200] + "..."

    return (
        f"{timestamp} "
        f"{level} "
        f"server=windows "
        f"[Windows:{log_name}] "
        f"[Provider:{provider}] "
        f"[EventID:{event_id}] "
        f"{message}\n"
    )


def _initialize_windows_event_positions():
    """
    Start from the newest existing Windows event.

    This prevents old Event Viewer records from being dumped into active.log
    every time the Flask application starts.
    """
    for log_name in WINDOWS_EVENT_LOGS:
        try:
            events = _get_windows_events(
                log_name,
                max_events=1,
            )

            if events:
                newest = events[0]

                try:
                    record_id = int(
                        newest.get("RecordId", 0) or 0
                    )
                except (TypeError, ValueError):
                    record_id = 0

                _windows_last_record_ids[log_name] = record_id

        except Exception as exc:
            print(
                f"Could not initialize Windows {log_name} position:",
                exc,
            )


def _collect_windows_log(log_name):
    """Append only new events from one Windows Event Log."""
    events = _get_windows_events(
        log_name,
        max_events=50,
    )

    if not events:
        return

    def record_id(event):
        try:
            return int(event.get("RecordId", 0) or 0)
        except (TypeError, ValueError):
            return 0

    # Oldest first so active.log remains chronological.
    events.sort(key=record_id)

    new_lines = []

    for event in events:
        current_record_id = record_id(event)

        if current_record_id <= _windows_last_record_ids[log_name]:
            continue

        new_lines.append(
            _windows_event_to_log_line(
                event,
                log_name,
            )
        )

        _windows_last_record_ids[log_name] = current_record_id

    if not new_lines:
        return

    try:
        with open(
            ACTIVE_LOG,
            "a",
            encoding="utf-8",
        ) as file:
            file.writelines(new_lines)

        print(
            f"[WINDOWS LOG] Added "
            f"{len(new_lines)} {log_name} event(s)"
        )

    except Exception as exc:
        print(
            "Could not append Windows events to active.log:",
            exc,
        )


def _windows_log_collector_worker():
    """Background worker for Windows Event Viewer monitoring."""
    global _windows_collector_running

    print("---------------------------------------")
    print(" Windows Live Log Collector Started")
    print("---------------------------------------")
    print("Sources:")

    for log_name in WINDOWS_EVENT_LOGS:
        print(f" - {log_name}")

    print("Destination:")
    print(f" - {ACTIVE_LOG}")

    print(f"Interval: {WINDOWS_COLLECT_INTERVAL} seconds")
    print("---------------------------------------")

    while _windows_collector_running:
        try:
            for log_name in WINDOWS_EVENT_LOGS:
                _collect_windows_log(log_name)

        except Exception as exc:
            print(
                "Windows live collector error:",
                exc,
            )

        time.sleep(WINDOWS_COLLECT_INTERVAL)


def start_windows_log_collector():
    """Start Windows Event Viewer monitoring once."""
    global _windows_collector_running
    global _windows_collector_thread

    if _windows_collector_running:
        return

    _initialize_windows_event_positions()

    _windows_collector_running = True

    _windows_collector_thread = threading.Thread(
        target=_windows_log_collector_worker,
        name="windows-event-log-collector",
        daemon=True,
    )

    _windows_collector_thread.start()


def stop_windows_log_collector():
    """Stop Windows Event Viewer monitoring."""
    global _windows_collector_running

    _windows_collector_running = False


def file_signature():

    if not ACTIVE_LOG.exists():
        return "missing"

    stat = ACTIVE_LOG.stat()

    return (
        f"{stat.st_mtime_ns}-"
        f"{stat.st_size}"
    )


def calculate_risk(
    anomalies,
    critical_logs,
    error_logs,
    warning_logs,
    total_logs
):

    if total_logs <= 0:
        return 0

    score = (
        anomalies * 5
        + critical_logs * 15
        + error_logs * 8
        + warning_logs * 2
    )

    score = score / max(total_logs, 1)

    return int(
        min(
            100,
            max(
                0,
                score * 10
            )
        )
    )


def calculate_health(
    anomalies,
    critical_logs,
    error_logs,
    warning_logs,
    total_logs
):

    if total_logs <= 0:
        return 100

    risk = calculate_risk(
        anomalies,
        critical_logs,
        error_logs,
        warning_logs,
        total_logs
    )

    return max(
        0,
        min(
            100,
            100 - risk
        )
    )


def fingerprint_for(row):

    message = str(
        row.get("Message", "")
    ).strip().lower()

    severity = str(
        row.get("Severity", "")
    ).lower()

    server = str(
        row.get("Server", "")
    ).lower()

    # Normalize numbers so:
    # connection failed 100
    # connection failed 200
    # are treated as the same problem.
    import re

    message = re.sub(
        r"\d+",
        "<number>",
        message
    )

    value = (
        f"{server}|"
        f"{severity}|"
        f"{message}"
    )

    return hashlib.sha256(
        value.encode()
    ).hexdigest()[:24]


def generate_incident_id():

    return (
        "INC-"
        + datetime.now().strftime(
            "%Y%m%d%H%M%S"
        )
        + "-"
        + str(random.randint(100, 999))
    )


def build_metric_details(
    total,
    normal,
    anomalies,
    warnings,
    critical,
    errors,
    health,
    risk
):

    return {

        "total": {
            "title": "Total Logs",
            "value": total,
            "definition": (
                "Total number of log events "
                "currently analysed."
            ),
            "detail": (
                f"The current stream contains "
                f"{total} log events."
            ),
            "signal": (
                "Higher volume provides more "
                "evidence for trend analysis."
            ),
            "action": (
                "Continue monitoring the stream "
                "for unusual changes."
            )
        },

        "normal": {
            "title": "Normal Logs",
            "value": normal,
            "definition": (
                "Events whose severity and "
                "behaviour appear normal."
            ),
            "detail": (
                f"{normal} events are currently "
                "classified as normal."
            ),
            "signal": (
                "Normal events indicate stable "
                "application behaviour."
            ),
            "action": (
                "No immediate action is required."
            )
        },

        "anomalies": {
            "title": "AI Anomalies",
            "value": anomalies,
            "definition": (
                "Events whose patterns differ "
                "from expected behaviour."
            ),
            "detail": (
                f"{anomalies} anomalous event(s) "
                "were detected."
            ),
            "signal": (
                "Anomaly confidence is based on "
                "pattern and severity signals."
            ),
            "action": (
                "Review the anomaly explanation "
                "and supporting log evidence."
            )
        },

        "warnings": {
            "title": "Warnings",
            "value": warnings,
            "definition": (
                "Events that indicate potential "
                "degradation."
            ),
            "detail": (
                f"{warnings} warning event(s) "
                "were detected."
            ),
            "signal": (
                "Warnings can become incidents "
                "if the pattern increases."
            ),
            "action": (
                "Monitor recurring warning patterns."
            )
        },

        "critical": {
            "title": "Critical Logs",
            "value": critical,
            "definition": (
                "Highest-priority operational events."
            ),
            "detail": (
                f"{critical} critical event(s) "
                "were detected."
            ),
            "signal": (
                "Critical events can significantly "
                "affect system availability."
            ),
            "action": (
                "Investigate immediately."
            )
        },

        "health": {
            "title": "System Health",
            "value": health,
            "definition": (
                "Estimated health of the current "
                "log stream."
            ),
            "detail": (
                f"Current estimated health is "
                f"{health}%."
            ),
            "signal": (
                f"Current calculated risk is "
                f"{risk}/100."
            ),
            "action": (
                "Investigate high-risk anomalies "
                "and critical events."
            )
        }
    }


def build_trend(rows):

    buckets = {}

    for row in rows:

        timestamp = row.get(
            "Timestamp",
            ""
        )

        label = timestamp[-8:] if timestamp else "--"

        if label not in buckets:
            buckets[label] = {
                "label": label,
                "total": 0,
                "anomalies": 0,
                "errors": 0
            }

        buckets[label]["total"] += 1

        if row.get("anomaly"):
            buckets[label]["anomalies"] += 1

        if row.get("Level") in {
            "ERROR",
            "CRITICAL",
            "FATAL"
        }:
            buckets[label]["errors"] += 1

    return list(
        buckets.values()
    )[-20:]


def analyze_current_logs():

    if not ACTIVE_LOG.exists():

        return {
            "total_logs": 0,
            "anomalies": 0,
            "normal": 0,
            "error_logs": 0,
            "warning_logs": 0,
            "critical_logs": 0,
            "system_health": 100,
            "risk_score": 0,
            "root_cause": "No logs available",
            "root_cause_evidence": [],
            "incident_summary": (
                "Upload a log file to begin."
            ),
            "recommendations": [],
            "severity_distribution": {},
            "metric_details": {},
            "trend": [],
            "rows": [],
            "incidents": get_incidents(),
            "recurring_problems": [],
            "source_file": "active.log",
            "updated_at": datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"
            ),
            "updated": False,
            "new_logs": 0,
            "live_status": "Waiting for logs",
            "demo_mode": _live_state["demo_mode"]
        }

    rows = parse_log_file(
        ACTIVE_LOG
    )

    analyzed = detect_anomalies(rows)

    total_logs = len(analyzed)

    anomalies = sum(
        1
        for row in analyzed
        if row.get("anomaly")
    )

    error_logs = sum(
        1
        for row in analyzed
        if row.get("Level") == "ERROR"
    )

    critical_logs = sum(
        1
        for row in analyzed
        if row.get("Level") in {
            "CRITICAL",
            "FATAL"
        }
    )

    warning_logs = sum(
        1
        for row in analyzed
        if row.get("Level") == "WARNING"
    )

    normal = max(
        0,
        total_logs
        - anomalies
        - warning_logs
        - error_logs
        - critical_logs
    )

    risk_score = calculate_risk(
        anomalies,
        critical_logs,
        error_logs,
        warning_logs,
        total_logs
    )

    system_health = calculate_health(
        anomalies,
        critical_logs,
        error_logs,
        warning_logs,
        total_logs
    )

    root = build_root_cause(
        analyzed
    )

    recommendations = build_recommendations(
        analyzed,
        root
    )

    summary = build_incident_summary(
        total_logs,
        anomalies,
        warning_logs,
        error_logs,
        critical_logs,
        system_health,
        root
    )

    # Add incident records for meaningful signals.
    meaningful = [
        row
        for row in analyzed
        if (
            row.get("anomaly")
            or row.get("Level") in {
                "ERROR",
                "CRITICAL",
                "FATAL"
            }
        )
    ]

    for row in meaningful[-10:]:

        fingerprint = fingerprint_for(
            row
        )

        evidence = (
            row.get("explanation")
            or ""
        )

        create_incident(
            incident_id=generate_incident_id(),
            timestamp=row.get(
                "Timestamp",
                datetime.now().strftime(
                    "%Y-%m-%d %H:%M:%S"
                )
            ),
            server=row.get(
                "Server",
                "production"
            ),
            severity=row.get(
                "Severity",
                "Anomaly"
            ),
            message=row.get(
                "Message",
                ""
            ),
            risk_score=risk_score,
            root_cause=root.get(
                "title",
                "Unknown"
            ),
            recommendation=(
                recommendations[0]
                if recommendations
                else "Investigate the event."
            ),
            evidence=evidence,
            fingerprint=fingerprint
        )

    incidents = get_incidents()

    signature = file_signature()

    previous_signature = (
        _live_state["last_signature"]
    )

    new_logs = max(
        0,
        total_logs
        - _live_state["last_count"]
    )

    updated = (
        signature != previous_signature
    )

    _live_state["last_signature"] = signature
    _live_state["last_count"] = total_logs

    result_rows = []

    for row in analyzed[-100:]:

        result_rows.append({
            "Timestamp": row.get(
                "Timestamp"
            ),
            "Level": row.get(
                "Level"
            ),
            "Severity": row.get(
                "Severity"
            ),
            "Message": row.get(
                "Message"
            ),
            "Server": row.get(
                "Server"
            ),
            "Status": (
                "Anomaly"
                if row.get("anomaly")
                else "Normal"
            ),
            "Confidence": row.get(
                "confidence",
                0
            ),
            "Explanation": row.get(
                "explanation",
                ""
            )
        })

    return {
        "total_logs": total_logs,
        "anomalies": anomalies,
        "normal": normal,
        "error_logs": error_logs,
        "warning_logs": warning_logs,
        "critical_logs": critical_logs,
        "system_health": system_health,
        "risk_score": risk_score,

        "root_cause": root.get(
            "title",
            "No root cause"
        ),

        "root_cause_evidence": root.get(
            "evidence",
            []
        ),

        "incident_summary": summary,

        "recommendations": recommendations,

        "severity_distribution": {
            "Normal": normal,
            "Anomalies": anomalies,
            "Warnings": warning_logs,
            "Errors": error_logs,
            "Critical": critical_logs
        },

        "metric_details": build_metric_details(
            total_logs,
            normal,
            anomalies,
            warning_logs,
            critical_logs,
            error_logs,
            system_health,
            risk_score
        ),

        "trend": build_trend(
            analyzed
        ),

        "rows": result_rows,

        "incidents": incidents,

        "recurring_problems": recurring_problems(
            analyzed
        ),

        "source_file": "active.log",

        "updated_at": datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        ),

        "updated": updated,

        "new_logs": new_logs,

        "live_status": "Live monitoring active",

        "demo_mode": _live_state[
            "demo_mode"
        ]
    }


@app.route("/")
def home():

    data = analyze_current_logs()

    return render_template(
        "index.html",
        **data,
        poll_interval=POLL_INTERVAL
    )


@app.route(
    "/analyze",
    methods=["POST"]
)
def analyze_upload():

    uploaded = request.files.get(
        "logfile"
    )

    if not uploaded:
        return redirect(
            url_for("home")
        )

    filename = secure_filename(
        uploaded.filename
    )

    if not filename:
        return redirect(
            url_for("home")
        )

    uploaded.save(
        ACTIVE_LOG
    )

    _live_state["last_signature"] = None
    _live_state["last_count"] = 0

    return redirect(
        url_for("home")
    )


@app.route(
    "/api/live-analysis"
)
def live_analysis():

    with _live_lock:

        data = analyze_current_logs()

    return jsonify(data)


@app.route("/incidents")
def incidents():

    data = analyze_current_logs()

    return render_template(
        "incidents.html",
        incidents=get_incidents(
            limit=200
        ),
        recurring_problems=data.get(
            "recurring_problems",
            []
        ),
        live_status=data.get(
            "live_status"
        ),
        demo_mode=data.get(
            "demo_mode",
            False
        )
    )


@app.route(
    "/api/incidents/<incident_id>/status",
    methods=["POST"]
)
def change_incident_status(
    incident_id
):

    payload = request.get_json(
        silent=True
    ) or {}

    status = payload.get(
        "status"
    )

    if status not in {
        "Open",
        "Investigating",
        "Resolved"
    }:

        return jsonify({
            "error": "Invalid status"
        }), 400

    if not get_incident(
        incident_id
    ):

        return jsonify({
            "error": "Incident not found"
        }), 404

    update_incident_status(
        incident_id,
        status
    )

    return jsonify({
        "success": True,
        "incident_id": incident_id,
        "status": status
    })


@app.route(
    "/api/incidents/search"
)
def search_incidents():

    query = request.args.get(
        "q",
        ""
    ).strip().lower()

    severity = request.args.get(
        "severity",
        ""
    ).strip().lower()

    status = request.args.get(
        "status",
        ""
    ).strip().lower()

    incidents = get_incidents(
        limit=500
    )

    results = []

    for incident in incidents:

        text = " ".join([
            str(incident.get(
                "incident_id",
                ""
            )),
            str(incident.get(
                "server",
                ""
            )),
            str(incident.get(
                "message",
                ""
            )),
            str(incident.get(
                "root_cause",
                ""
            ))
        ]).lower()

        if query and query not in text:
            continue

        if (
            severity
            and str(
                incident.get(
                    "severity",
                    ""
                )
            ).lower() != severity
        ):
            continue

        if (
            status
            and str(
                incident.get(
                    "status",
                    ""
                )
            ).lower() != status
        ):
            continue

        results.append(
            incident
        )

    return jsonify({
        "incidents": results
    })


@app.route(
    "/api/recurring-problems"
)
def api_recurring_problems():

    data = analyze_current_logs()

    return jsonify(
        data.get(
            "recurring_problems",
            []
        )
    )


@app.route(
    "/export/incidents.csv"
)
def export_csv():

    incidents = get_incidents(
        limit=1000
    )

    output = io.StringIO()

    fields = [
        "incident_id",
        "timestamp",
        "server",
        "severity",
        "message",
        "status",
        "risk_score",
        "root_cause",
        "recommendation",
        "evidence",
        "occurrences"
    ]

    writer = csv.DictWriter(
        output,
        fieldnames=fields
    )

    writer.writeheader()

    for incident in incidents:

        writer.writerow({
            field: incident.get(
                field,
                ""
            )
            for field in fields
        })

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={
            "Content-Disposition":
            "attachment; filename=aiops_incidents.csv"
        }
    )


@app.route(
    "/export/incidents.pdf"
)
def export_pdf():

    incidents = get_incidents(
        limit=100
    )

    try:

        from reportlab.lib.pagesizes import A4
        from reportlab.platypus import (
            SimpleDocTemplate,
            Paragraph,
            Spacer,
            Table,
            TableStyle
        )
        from reportlab.lib import colors
        from reportlab.lib.styles import getSampleStyleSheet

    except ImportError:

        return (
            "Install reportlab using: "
            "pip install reportlab",
            500
        )

    output = io.BytesIO()

    document = SimpleDocTemplate(
        output,
        pagesize=A4
    )

    styles = getSampleStyleSheet()

    elements = []

    elements.append(
        Paragraph(
            "Gen-AI AIOps Incident Report",
            styles["Title"]
        )
    )

    elements.append(
        Spacer(1, 15)
    )

    table_data = [
        [
            "ID",
            "Severity",
            "Status",
            "Risk",
            "Root Cause"
        ]
    ]

    for incident in incidents:

        table_data.append([
            incident.get(
                "incident_id",
                ""
            ),
            incident.get(
                "severity",
                ""
            ),
            incident.get(
                "status",
                ""
            ),
            str(
                incident.get(
                    "risk_score",
                    ""
                )
            ),
            incident.get(
                "root_cause",
                ""
            )
        ])

    table = Table(
        table_data,
        repeatRows=1
    )

    table.setStyle(
        TableStyle([
            (
                "BACKGROUND",
                (0, 0),
                (-1, 0),
                colors.HexColor(
                    "#172033"
                )
            ),
            (
                "TEXTCOLOR",
                (0, 0),
                (-1, 0),
                colors.white
            ),
            (
                "GRID",
                (0, 0),
                (-1, -1),
                0.5,
                colors.grey
            ),
            (
                "VALIGN",
                (0, 0),
                (-1, -1),
                "TOP"
            )
        ])
    )

    elements.append(table)

    document.build(
        elements
    )

    output.seek(0)

    return Response(
        output.read(),
        mimetype="application/pdf",
        headers={
            "Content-Disposition":
            "attachment; filename=aiops_incidents.pdf"
        }
    )


def demo_log_line():

    timestamp = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    normal_messages = [
        "INFO server=api-01 request completed successfully",
        "INFO server=api-01 health check completed",
        "INFO server=worker-01 background task completed",
        "INFO server=database-01 connection pool healthy",
    ]

    problem_messages = [
        "WARNING server=api-01 response latency increased",
        "ERROR server=api-01 request timeout detected",
        "ERROR server=database-01 database connection failed",
        "CRITICAL server=api-01 service unavailable",
        "ERROR server=worker-01 task execution failed",
    ]

    if random.random() < 0.72:
        message = random.choice(
            normal_messages
        )
    else:
        message = random.choice(
            problem_messages
        )

    return f"{timestamp} {message}\n"


@app.route(
    "/api/demo/toggle",
    methods=["POST"]
)
def toggle_demo():

    _live_state["demo_mode"] = not _live_state[
        "demo_mode"
    ]

    if _live_state["demo_mode"]:

        start_demo_thread()

    return jsonify({
        "demo_mode":
            _live_state["demo_mode"]
    })


def demo_worker():

    while _live_state[
        "demo_mode"
    ]:

        try:

            with open(
                ACTIVE_LOG,
                "a",
                encoding="utf-8"
            ) as file:

                file.write(
                    demo_log_line()
                )

            time.sleep(2)

        except Exception:
            time.sleep(2)


def start_demo_thread():

    thread = threading.Thread(
        target=demo_worker,
        daemon=True
    )

    thread.start()


initialize_database()


if __name__ == "__main__":

    # Start live Windows Event Viewer collection.
    # New Application/System events are appended to active.log and are then
    # analysed by the existing live AIOps pipeline.
    start_windows_log_collector()

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True,
        use_reloader=False
    )