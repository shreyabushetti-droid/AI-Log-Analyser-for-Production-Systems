"""
Flexible log parser for the AIOps platform.
"""

import re
from datetime import datetime


LEVEL_PATTERN = re.compile(
    r"\b(DEBUG|INFO|NOTICE|WARN|WARNING|ERROR|CRITICAL|FATAL)\b",
    re.IGNORECASE
)


TIMESTAMP_PATTERNS = [
    re.compile(
        r"(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})"
    ),
    re.compile(
        r"(\d{4}/\d{2}/\d{2}[ T]\d{2}:\d{2}:\d{2})"
    ),
]


def extract_timestamp(line):
    for pattern in TIMESTAMP_PATTERNS:
        match = pattern.search(line)

        if match:
            value = match.group(1)

            for fmt in [
                "%Y-%m-%d %H:%M:%S",
                "%Y-%m-%dT%H:%M:%S",
                "%Y/%m/%d %H:%M:%S",
            ]:
                try:
                    return datetime.strptime(
                        value,
                        fmt
                    ).strftime(
                        "%Y-%m-%d %H:%M:%S"
                    )
                except ValueError:
                    pass

    return datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )


def extract_level(line):
    match = LEVEL_PATTERN.search(line)

    if not match:
        return "INFO"

    level = match.group(1).upper()

    if level == "WARN":
        return "WARNING"

    return level


def extract_server(line):
    patterns = [
        r"\bserver[=: ]+([A-Za-z0-9_.-]+)",
        r"\bhost[=: ]+([A-Za-z0-9_.-]+)",
        r"\bnode[=: ]+([A-Za-z0-9_.-]+)",
    ]

    for pattern in patterns:
        match = re.search(
            pattern,
            line,
            re.IGNORECASE
        )

        if match:
            return match.group(1)

    return "production"


def clean_message(line):
    message = line.strip()

    for pattern in TIMESTAMP_PATTERNS:
        message = pattern.sub("", message)

    message = LEVEL_PATTERN.sub("", message, count=1)

    message = re.sub(
        r"^\s*[-|:]+\s*",
        "",
        message
    )

    return message.strip()


def parse_line(line):
    if not line or not line.strip():
        return None

    level = extract_level(line)

    message = clean_message(line)

    severity = "Normal"

    if level in {"CRITICAL", "FATAL"}:
        severity = "Critical"

    elif level == "ERROR":
        severity = "Error"

    elif level == "WARNING":
        severity = "Warning"

    return {
        "Timestamp": extract_timestamp(line),
        "Level": level,
        "Severity": severity,
        "Server": extract_server(line),
        "Message": message,
    }


def parse_logs(content):
    rows = []

    for line in content.splitlines():
        parsed = parse_line(line)

        if parsed:
            rows.append(parsed)

    return rows


def parse_log_file(path):
    with open(
        path,
        "r",
        encoding="utf-8",
        errors="ignore"
    ) as file:
        content = file.read()

    return parse_logs(content)