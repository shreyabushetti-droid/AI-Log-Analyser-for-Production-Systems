import os
import json
import subprocess
import threading
import time
from datetime import datetime


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_DIR = os.path.join(BASE_DIR, "logs")
ACTIVE_LOG = os.path.join(LOG_DIR, "active.log")

# Windows logs we want to collect
WINDOWS_LOGS = [
    "Application",
    "System"
]

COLLECT_INTERVAL = 3

_running = False
_thread = None

# Remember the last Windows event ID we processed
last_record_ids = {
    "Application": 0,
    "System": 0
}


def ensure_log_directory():
    os.makedirs(LOG_DIR, exist_ok=True)

    if not os.path.exists(ACTIVE_LOG):
        open(ACTIVE_LOG, "a", encoding="utf-8").close()


def map_windows_level(level):
    """
    Convert Windows event levels into the levels
    used by the AIOps dashboard.
    """

    if not level:
        return "INFO"

    level = str(level).lower()

    if "critical" in level:
        return "CRITICAL"

    if "error" in level:
        return "ERROR"

    if "warning" in level or "warn" in level:
        return "WARNING"

    return "INFO"


def run_powershell(command):
    """
    Execute a PowerShell command and return its output.
    """

    try:
        result = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                command
            ],
            capture_output=True,
            text=True,
            timeout=15
        )

        if result.returncode != 0:
            print("PowerShell error:", result.stderr)
            return ""

        return result.stdout.strip()

    except Exception as exc:
        print("PowerShell execution error:", exc)
        return ""


def get_windows_events(log_name, max_events=20):
    """
    Read recent events from Windows Event Viewer.
    """

    command = f"""
    Get-WinEvent -LogName '{log_name}' -MaxEvents {max_events} |
    Select-Object TimeCreated, LevelDisplayName, Id, RecordId, ProviderName, Message |
    ConvertTo-Json -Compress
    """

    output = run_powershell(command)

    if not output:
        return []

    try:
        data = json.loads(output)

        if isinstance(data, dict):
            data = [data]

        return data

    except Exception as exc:
        print(f"Could not parse {log_name} events:", exc)
        return []


def normalize_event(event, log_name):
    """
    Convert a Windows Event Viewer event
    into the log format understood by the project.
    """

    timestamp = event.get("TimeCreated")

    if timestamp:
        try:
            # PowerShell usually returns ISO-style timestamps
            timestamp = str(timestamp).replace("T", " ")

            if "." in timestamp:
                timestamp = timestamp.split(".")[0]

            if "Z" in timestamp:
                timestamp = timestamp.replace("Z", "")

        except Exception:
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    else:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    level = map_windows_level(
        event.get("LevelDisplayName", "Information")
    )

    provider = str(
        event.get("ProviderName", "Windows")
    ).strip()

    event_id = event.get("Id", "")

    message = str(
        event.get("Message", "Windows event detected")
    ).replace("\r", " ").replace("\n", " ").strip()

    # Limit extremely long Windows messages
    if len(message) > 1000:
        message = message[:1000]

    return (
        f"{timestamp} {level} "
        f"[Windows:{log_name}] "
        f"[Provider:{provider}] "
        f"[EventID:{event_id}] "
        f"{message}\n"
    )


def collect_log(log_name):
    """
    Collect new events from one Windows log.
    """

    events = get_windows_events(log_name)

    if not events:
        return

    # Sort oldest -> newest
    events.sort(
        key=lambda x: int(x.get("RecordId", 0) or 0)
    )

    new_lines = []

    for event in events:

        record_id = int(
            event.get("RecordId", 0) or 0
        )

        if record_id <= last_record_ids[log_name]:
            continue

        line = normalize_event(
            event,
            log_name
        )

        new_lines.append(line)

        last_record_ids[log_name] = record_id

    if not new_lines:
        return

    try:

        with open(
            ACTIVE_LOG,
            "a",
            encoding="utf-8"
        ) as file:

            file.writelines(new_lines)

        print(
            f"[WINDOWS LOG] Added "
            f"{len(new_lines)} {log_name} event(s)"
        )

    except Exception as exc:
        print("Could not write Windows events:", exc)


def collector_loop():
    global _running

    print("---------------------------------------")
    print(" Windows Live Log Collector Started")
    print("---------------------------------------")
    print("Sources:")

    for log_name in WINDOWS_LOGS:
        print(" -", log_name)

    print("Destination:")
    print(" -", ACTIVE_LOG)

    print("---------------------------------------")

    while _running:

        try:

            for log_name in WINDOWS_LOGS:

                collect_log(log_name)

        except Exception as exc:

            print(
                "Windows collector error:",
                exc
            )

        time.sleep(
            COLLECT_INTERVAL
        )


def start_windows_log_collector():
    global _running
    global _thread

    if _running:
        return

    ensure_log_directory()

    _running = True

    _thread = threading.Thread(
        target=collector_loop,
        name="windows-log-collector",
        daemon=True
    )

    _thread.start()


def stop_windows_log_collector():
    global _running

    _running = False


if __name__ == "__main__":

    start_windows_log_collector()

    try:

        while True:
            time.sleep(1)

    except KeyboardInterrupt:

        print(
            "\nStopping Windows log collector..."
        )

        stop_windows_log_collector()