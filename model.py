"""
AI model and intelligence utilities for the Gen-AI AIOps platform.
"""

from collections import Counter
from typing import List, Dict, Any
import re

import numpy as np

try:
    from sklearn.ensemble import IsolationForest
    SKLEARN_AVAILABLE = True
except Exception:
    SKLEARN_AVAILABLE = False


def _message_text(row):
    return str(
        row.get("Message")
        or row.get("message")
        or ""
    )


def _level(row):
    return str(
        row.get("Level")
        or row.get("level")
        or ""
    ).upper()


def _numeric_features(rows):
    """
    Convert log records into simple numerical features.

    These are intentionally lightweight so the application continues
    working even with different log formats.
    """

    features = []

    for row in rows:
        message = _message_text(row)
        level = _level(row)

        length = len(message)

        error_words = sum(
            message.lower().count(word)
            for word in [
                "error",
                "failed",
                "failure",
                "exception",
                "timeout",
                "refused",
            ]
        )

        critical_words = sum(
            message.lower().count(word)
            for word in [
                "critical",
                "fatal",
                "panic",
                "unavailable",
                "crash",
            ]
        )

        warning_words = sum(
            message.lower().count(word)
            for word in [
                "warning",
                "slow",
                "retry",
                "degraded",
            ]
        )

        level_score = {
            "DEBUG": 0,
            "INFO": 0,
            "NOTICE": 1,
            "WARNING": 2,
            "WARN": 2,
            "ERROR": 4,
            "CRITICAL": 6,
            "FATAL": 7,
        }.get(level, 1)

        features.append([
            length,
            error_words,
            critical_words,
            warning_words,
            level_score,
        ])

    return np.asarray(features, dtype=float)


def detect_anomalies(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Detect anomalous log records.

    Uses Isolation Forest when enough records exist.
    Falls back to deterministic rule-based scoring for small datasets.
    """

    if not rows:
        return []

    features = _numeric_features(rows)

    anomaly_indexes = set()

    if SKLEARN_AVAILABLE and len(rows) >= 8:

        model = IsolationForest(
            n_estimators=120,
            contamination="auto",
            random_state=42
        )

        predictions = model.fit_predict(features)
        scores = model.decision_function(features)

        for index, prediction in enumerate(predictions):
            if prediction == -1:
                anomaly_indexes.add(index)

        normalized = []

        minimum = float(scores.min())
        maximum = float(scores.max())

        for score in scores:
            if maximum == minimum:
                confidence = 50
            else:
                confidence = int(
                    max(
                        0,
                        min(
                            100,
                            ((maximum - score) /
                             (maximum - minimum)) * 100
                        )
                    )
                )

            normalized.append(confidence)

    else:
        normalized = [0] * len(rows)

    results = []

    for index, row in enumerate(rows):

        message = _message_text(row)
        level = _level(row)
        lower_message = message.lower()

        rule_signal = any(
            keyword in lower_message
            for keyword in [
                "error",
                "failed",
                "failure",
                "exception",
                "timeout",
                "critical",
                "fatal",
                "panic",
                "refused",
                "unavailable",
            ]
        )

        if index in anomaly_indexes or rule_signal:

            confidence = max(
                normalized[index] if index < len(normalized) else 0,
                65 if rule_signal else 0
            )

            if level in {"CRITICAL", "FATAL"}:
                confidence = max(confidence, 90)

            explanation_parts = []

            if level in {"CRITICAL", "FATAL"}:
                explanation_parts.append(
                    "Critical severity level detected"
                )

            if "timeout" in lower_message:
                explanation_parts.append(
                    "timeout pattern detected"
                )

            if "exception" in lower_message:
                explanation_parts.append(
                    "exception pattern detected"
                )

            if "failed" in lower_message or "failure" in lower_message:
                explanation_parts.append(
                    "failure pattern detected"
                )

            if not explanation_parts:
                explanation_parts.append(
                    "Log pattern differs from normal activity"
                )

            results.append({
                **row,
                "anomaly": True,
                "confidence": int(min(100, confidence)),
                "explanation": "; ".join(explanation_parts),
            })

        else:

            results.append({
                **row,
                "anomaly": False,
                "confidence": max(0, int(normalized[index])),
                "explanation": "Pattern consistent with normal activity",
            })

    return results


def build_root_cause(rows):
    """
    Determine a simple explainable root cause.
    """

    if not rows:
        return {
            "title": "No evidence yet",
            "summary": "Upload or stream logs to begin analysis.",
            "evidence": []
        }

    messages = [
        _message_text(row).lower()
        for row in rows
    ]

    def contains(term):
        return sum(term in message for message in messages)

    timeout_count = contains("timeout")
    connection_count = (
        contains("connection refused")
        + contains("connection failed")
        + contains("cannot connect")
    )
    database_count = (
        contains("database")
        + contains("sql")
        + contains("postgres")
        + contains("mysql")
    )
    memory_count = (
        contains("out of memory")
        + contains("memory")
    )
    authentication_count = (
        contains("authentication")
        + contains("unauthorized")
        + contains("forbidden")
    )

    scores = {
        "Network / service timeout": timeout_count,
        "Connection failure": connection_count,
        "Database / persistence issue": database_count,
        "Memory / resource pressure": memory_count,
        "Authentication / authorization issue": authentication_count,
    }

    cause, score = max(
        scores.items(),
        key=lambda item: item[1]
    )

    if score == 0:
        cause = "Application-level abnormal behaviour"

    evidence = []

    for row in rows:
        message = _message_text(row)

        lower = message.lower()

        if (
            cause.startswith("Network")
            and "timeout" in lower
        ):
            evidence.append(message)

        elif (
            cause.startswith("Connection")
            and (
                "connection" in lower
                or "refused" in lower
            )
        ):
            evidence.append(message)

        elif (
            cause.startswith("Database")
            and (
                "database" in lower
                or "sql" in lower
            )
        ):
            evidence.append(message)

        elif (
            cause.startswith("Memory")
            and "memory" in lower
        ):
            evidence.append(message)

        elif (
            cause.startswith("Authentication")
            and (
                "auth" in lower
                or "unauthorized" in lower
            )
        ):
            evidence.append(message)

    evidence = list(dict.fromkeys(evidence))[:5]

    return {
        "title": cause,
        "summary": (
            f"Detected {score} supporting signal(s) "
            f"for {cause.lower()}."
            if score
            else "No single dominant root cause was identified."
        ),
        "evidence": evidence
    }


def build_recommendations(rows, root_cause):
    recommendations = []

    cause = root_cause.get("title", "")

    if "timeout" in cause.lower():
        recommendations.extend([
            "Check service response latency.",
            "Verify upstream service availability.",
            "Review network and load-balancer timeouts."
        ])

    elif "connection" in cause.lower():
        recommendations.extend([
            "Verify target service availability.",
            "Check connection pool capacity.",
            "Inspect network connectivity and firewall rules."
        ])

    elif "database" in cause.lower():
        recommendations.extend([
            "Check database availability.",
            "Review database connection pool usage.",
            "Inspect slow queries and database errors."
        ])

    elif "memory" in cause.lower():
        recommendations.extend([
            "Check memory utilization.",
            "Inspect recent application deployments.",
            "Review processes with abnormal memory growth."
        ])

    elif "authentication" in cause.lower():
        recommendations.extend([
            "Verify credentials and tokens.",
            "Check authorization policy changes.",
            "Review authentication service availability."
        ])

    else:
        recommendations.extend([
            "Review the highlighted anomalous log events.",
            "Compare the current stream with recent normal behaviour.",
            "Monitor the next log events for recurrence."
        ])

    return recommendations[:5]


def build_incident_summary(
    total_logs,
    anomalies,
    warnings,
    errors,
    critical,
    health,
    root_cause
):
    if total_logs == 0:
        return "No logs are currently available for analysis."

    if critical:
        priority = "Critical signals require immediate attention."
    elif errors or anomalies:
        priority = "Elevated signals require investigation."
    elif warnings:
        priority = "The system is showing warning-level activity."
    else:
        priority = "The current log stream appears stable."

    return (
        f"{priority} "
        f"{total_logs} logs analysed with "
        f"{anomalies} anomalies, "
        f"{warnings} warnings, "
        f"{errors} errors and "
        f"{critical} critical events. "
        f"Current system health is {health}%. "
        f"Primary diagnosis: {root_cause.get('title', 'Unknown')}."
    )


def recurring_problems(rows, limit=5):
    counter = Counter()

    for row in rows:
        message = _message_text(row).strip()

        if not message:
            continue

        normalized = message.lower()

        normalized = re.sub(
            r"\b\d{1,4}[-/:]\d{1,2}[-/:]\d{1,4}\b",
            "<date>",
            normalized
        )

        normalized = re.sub(
            r"\b\d+\b",
            "<number>",
            normalized
        )

        counter[normalized] += 1

    return [
        {
            "problem": problem,
            "count": count
        }
        for problem, count in counter.most_common(limit)
    ]