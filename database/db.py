
import sqlite3
from pathlib import Path


# Determine the location of the project database
BASE_DIR = Path(__file__).resolve().parent.parent
DATABASE_PATH = BASE_DIR / "database" / "sentinel.db"


def get_connection():
    """
    Create a connection to the Sentinel SQLite database.
    """
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    """
    Create the security_events table and update its schema if needed.
    """
    connection = get_connection()

    connection.execute("""
        CREATE TABLE IF NOT EXISTS security_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            prompt TEXT NOT NULL,
            classification TEXT NOT NULL,
            detected_attacks TEXT NOT NULL,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            source TEXT NOT NULL DEFAULT 'direct'
        )
    """)

    columns = connection.execute(
        "PRAGMA table_info(security_events)"
    ).fetchall()

    column_names = [column["name"] for column in columns]

    if "source" not in column_names:
        connection.execute("""
            ALTER TABLE security_events
            ADD COLUMN source TEXT NOT NULL DEFAULT 'direct'
        """)

    connection.commit()
    connection.close()


def log_security_event(
    prompt,
    classification,
    detected_attacks,
    source="direct",
    deduplicate=False
):
    """
    Save an analyzed prompt and its detection results.

    When deduplicate is True, avoid logging an identical event
    from the same source within the last 24 hours.
    """
    connection = get_connection()

    attacks_text = ", ".join(detected_attacks)

    if deduplicate:
        existing_event = connection.execute("""
            SELECT id
            FROM security_events
            WHERE prompt = ?
              AND classification = ?
              AND detected_attacks = ?
              AND source = ?
              AND timestamp >= datetime('now', '-1 day')
            LIMIT 1
        """, (
            prompt,
            classification,
            attacks_text,
            source
        )).fetchone()

        if existing_event:
            connection.close()
            return False

    connection.execute("""
        INSERT INTO security_events (
            prompt,
            classification,
            detected_attacks,
            source
        )
        VALUES (?, ?, ?, ?)
    """, (
        prompt,
        classification,
        attacks_text,
        source
    ))

    connection.commit()
    connection.close()

    return True


def get_dashboard_stats():
    """
    Retrieve summary statistics for the security dashboard.
    """
    connection = get_connection()

    stats = connection.execute("""
        SELECT
            COUNT(*) AS total_events,
            SUM(CASE WHEN classification = 'normal' THEN 1 ELSE 0 END) AS normal_events,
            SUM(CASE WHEN classification = 'suspicious' THEN 1 ELSE 0 END) AS suspicious_events
        FROM security_events
    """).fetchone()

    connection.close()

    return dict(stats)


def get_recent_events():
    """
    Retrieve the 20 most recent security events.
    """
    connection = get_connection()

    events = connection.execute("""
        SELECT *
        FROM security_events
        ORDER BY id DESC
        LIMIT 20
    """).fetchall()

    connection.close()

    return [dict(event) for event in events]
