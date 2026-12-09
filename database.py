"""
SQLite persistence layer for the AIOps platform.
"""

import sqlite3
from pathlib import Path
from datetime import datetime


BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "aiops_incidents.db"


def get_connection():
    connection = sqlite3.connect(
        DB_PATH,
        check_same_thread=False
    )

    connection.row_factory = sqlite3.Row

    return connection


def initialize_database():

    connection = get_connection()

    cursor = connection.cursor()

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id TEXT UNIQUE,
            timestamp TEXT,
            server TEXT,
            severity TEXT,
            message TEXT,
            status TEXT DEFAULT 'Open',
            risk_score INTEGER DEFAULT 0,
            root_cause TEXT,
            recommendation TEXT,
            evidence TEXT,
            fingerprint TEXT,
            occurrences INTEGER DEFAULT 1,
            first_seen TEXT,
            last_seen TEXT,
            resolved_at TEXT
        )
        """
    )

    connection.commit()

    # Migration for older databases.
    existing = {
        row["name"]
        for row in cursor.execute(
            "PRAGMA table_info(incidents)"
        ).fetchall()
    }

    migrations = {
        "evidence": "TEXT",
        "fingerprint": "TEXT",
        "occurrences": "INTEGER DEFAULT 1",
        "first_seen": "TEXT",
        "last_seen": "TEXT",
        "resolved_at": "TEXT",
    }

    for column, data_type in migrations.items():

        if column not in existing:

            cursor.execute(
                f"ALTER TABLE incidents "
                f"ADD COLUMN {column} {data_type}"
            )

    connection.commit()
    connection.close()


def create_incident(
    incident_id,
    timestamp,
    server,
    severity,
    message,
    risk_score,
    root_cause,
    recommendation,
    evidence="",
    fingerprint=""
):

    connection = get_connection()
    cursor = connection.cursor()

    now = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    # Deduplication.
    if fingerprint:

        existing = cursor.execute(
            """
            SELECT *
            FROM incidents
            WHERE fingerprint = ?
            AND status != 'Resolved'
            ORDER BY id DESC
            LIMIT 1
            """,
            (fingerprint,)
        ).fetchone()

        if existing:

            cursor.execute(
                """
                UPDATE incidents
                SET occurrences = occurrences + 1,
                    last_seen = ?,
                    timestamp = ?,
                    risk_score = ?,
                    evidence = ?
                WHERE id = ?
                """,
                (
                    now,
                    timestamp,
                    risk_score,
                    evidence,
                    existing["id"]
                )
            )

            connection.commit()

            result = cursor.execute(
                "SELECT * FROM incidents WHERE id = ?",
                (existing["id"],)
            ).fetchone()

            connection.close()

            return dict(result)

    cursor.execute(
        """
        INSERT INTO incidents (
            incident_id,
            timestamp,
            server,
            severity,
            message,
            status,
            risk_score,
            root_cause,
            recommendation,
            evidence,
            fingerprint,
            occurrences,
            first_seen,
            last_seen
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            incident_id,
            timestamp,
            server,
            severity,
            message,
            "Open",
            risk_score,
            root_cause,
            recommendation,
            evidence,
            fingerprint,
            1,
            now,
            now
        )
    )

    connection.commit()

    result = cursor.execute(
        "SELECT * FROM incidents WHERE id = ?",
        (cursor.lastrowid,)
    ).fetchone()

    connection.close()

    return dict(result)


def get_incidents(limit=100):

    connection = get_connection()

    rows = connection.execute(
        """
        SELECT *
        FROM incidents
        ORDER BY id DESC
        LIMIT ?
        """,
        (limit,)
    ).fetchall()

    connection.close()

    return [dict(row) for row in rows]


def get_incident(incident_id):

    connection = get_connection()

    row = connection.execute(
        """
        SELECT *
        FROM incidents
        WHERE incident_id = ?
        """,
        (incident_id,)
    ).fetchone()

    connection.close()

    return dict(row) if row else None


def update_incident_status(
    incident_id,
    status
):

    allowed = {
        "Open",
        "Investigating",
        "Resolved"
    }

    if status not in allowed:
        raise ValueError(
            "Invalid incident status"
        )

    connection = get_connection()

    resolved_at = None

    if status == "Resolved":
        resolved_at = datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )

    connection.execute(
        """
        UPDATE incidents
        SET status = ?,
            resolved_at = ?
        WHERE incident_id = ?
        """,
        (
            status,
            resolved_at,
            incident_id
        )
    )

    connection.commit()

    connection.close()


def incident_exists(fingerprint):

    connection = get_connection()

    row = connection.execute(
        """
        SELECT *
        FROM incidents
        WHERE fingerprint = ?
        AND status != 'Resolved'
        LIMIT 1
        """,
        (fingerprint,)
    ).fetchone()

    connection.close()

    return dict(row) if row else None


initialize_database()