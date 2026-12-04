
import sqlite3
from contextlib import contextmanager
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent
DATABASE_PATH = BASE_DIR / "database" / "sentinel.db"

DIRECT_SOURCE = "direct"
VALID_SOURCES = {
    "direct",
    "indirect",
    "article_assistant",
}

VALID_DETECTION_METHODS = {
    "regex",
    "gemini",
    "both",
    "unknown",
}

MAX_PROMPT_LENGTH = 5000
MAX_PAGE_SIZE = 500
DEFAULT_PAGE_SIZE = 100
DEFAULT_RETENTION_DAYS = 90


def get_connection():
    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(DATABASE_PATH, timeout=10)
    connection.row_factory = sqlite3.Row
    return connection


@contextmanager
def connection_scope():
    """Open a connection and always close it afterward."""

    connection = get_connection()

    try:
        yield connection
    finally:
        connection.close()


def _escape_like(value):
    """Escape LIKE wildcards so user input is matched literally."""

    return (
        value.replace("\\", "\\\\")
        .replace("%", "\\%")
        .replace("_", "\\_")
    )


def _normalize_attacks(detected_attacks):
    """Convert detected attack categories into a consistent string."""

    if not detected_attacks:
        return ""

    if isinstance(detected_attacks, str):
        detected_attacks = [detected_attacks]

    return ", ".join(
        str(attack).strip()
        for attack in detected_attacks
        if str(attack).strip()
    )


def initialize_database():
    """Create the database table, apply migrations, and create indexes."""

    with connection_scope() as connection:
        connection.execute("PRAGMA journal_mode=WAL")

        connection.execute("""
            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                prompt TEXT NOT NULL,
                classification TEXT NOT NULL,
                detected_attacks TEXT NOT NULL,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                source TEXT NOT NULL DEFAULT 'direct',
                detection_method TEXT NOT NULL DEFAULT 'unknown'
            )
        """)

        existing_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(security_events)"
            )
        }

        # These definitions are fixed constants, not user input.
        migrations = {
            "source": "TEXT NOT NULL DEFAULT 'direct'",
            "detection_method": "TEXT NOT NULL DEFAULT 'unknown'",
        }

        for column, definition in migrations.items():
            if column not in existing_columns:
                connection.execute(
                    f"ALTER TABLE security_events ADD COLUMN {column} {definition}"
                )

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_security_events_source_time
            ON security_events (source, timestamp)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_security_events_timestamp
            ON security_events (timestamp)
        """)

        connection.commit()


def log_security_event(
    prompt,
    classification,
    detected_attacks,
    source=DIRECT_SOURCE,
    deduplicate=False,
    detection_method="unknown"
):
    """Save suspicious activity only."""

    # Never persist normal messages or content.
    if classification != "suspicious":
        return False

    if source not in VALID_SOURCES:
        raise ValueError("Invalid security event source.")

    if detection_method not in VALID_DETECTION_METHODS:
        raise ValueError("Invalid detection method.")

    prompt = str(prompt or "")[:MAX_PROMPT_LENGTH]
    attacks_text = _normalize_attacks(detected_attacks)

    with connection_scope() as connection:
        # Make the duplicate check and insert atomic.
        connection.execute("BEGIN IMMEDIATE")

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
                connection.rollback()
                return False

        connection.execute("""
            INSERT INTO security_events (
                prompt,
                classification,
                detected_attacks,
                source,
                detection_method
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            prompt,
            classification,
            attacks_text,
            source,
            detection_method
        ))

        connection.commit()
        return True


def get_dashboard_stats():
    """Return statistics for suspicious security events."""

    with connection_scope() as connection:
        sources = connection.execute("""
            SELECT source, COUNT(*) AS count
            FROM security_events
            WHERE classification = 'suspicious'
            GROUP BY source
        """).fetchall()

        categories = connection.execute("""
            SELECT detected_attacks, COUNT(*) AS count
            FROM security_events
            WHERE classification = 'suspicious'
            GROUP BY detected_attacks
        """).fetchall()

    source_counts = {
        row["source"]: row["count"]
        for row in sources
    }

    category_counts = {}

    for row in categories:
        for category in row["detected_attacks"].split(", "):
            if category:
                category_counts[category] = (
                    category_counts.get(category, 0) + row["count"]
                )

    return {
        "total_events": sum(source_counts.values()),
        "direct_events": source_counts.get(DIRECT_SOURCE, 0),
        "indirect_events": sum(
            count
            for source, count in source_counts.items()
            if source != DIRECT_SOURCE
        ),
        "category_counts": category_counts
    }


def get_recent_events(
    search="",
    source="",
    category="",
    limit=DEFAULT_PAGE_SIZE,
    offset=0
):
    """Retrieve suspicious events with optional filters and pagination."""

    try:
        limit = int(limit)
        offset = int(offset)
    except (TypeError, ValueError):
        raise ValueError("Limit and offset must be valid integers.")

    limit = max(1, min(limit, MAX_PAGE_SIZE))
    offset = max(0, offset)

    if source and source not in VALID_SOURCES:
        raise ValueError("Invalid security event source.")

    query = """
        SELECT *
        FROM security_events
        WHERE classification = 'suspicious'
    """

    parameters = []

    if search:
        search = str(search)
        query += " AND prompt LIKE ? ESCAPE '\\'"
        parameters.append(f"%{_escape_like(search)}%")

    if source:
        query += " AND source = ?"
        parameters.append(source)

    if category:
        category = str(category)
        query += """
            AND (', ' || detected_attacks || ', ') LIKE ? ESCAPE '\\'
        """
        parameters.append(f"%, {_escape_like(category)}, %")

    query += " ORDER BY id DESC LIMIT ? OFFSET ?"
    parameters.extend([limit, offset])

    with connection_scope() as connection:
        events = connection.execute(query, parameters).fetchall()

    return [dict(event) for event in events]


def get_security_event(event_id):
    """Retrieve one suspicious event by ID."""

    try:
        event_id = int(event_id)
    except (TypeError, ValueError):
        return None

    with connection_scope() as connection:
        event = connection.execute("""
            SELECT *
            FROM security_events
            WHERE id = ?
              AND classification = 'suspicious'
        """, (event_id,)).fetchone()

    return dict(event) if event else None


def purge_old_events(days=DEFAULT_RETENTION_DAYS):
    """Delete events older than the retention period."""

    try:
        days = int(days)
    except (TypeError, ValueError):
        raise ValueError("Retention period must be a valid integer.")

    if days < 1:
        raise ValueError("Retention period must be at least one day.")

    with connection_scope() as connection:
        cursor = connection.execute(
            """
            DELETE FROM security_events
            WHERE timestamp < datetime('now', ?)
            """,
            (f"-{days} days",)
        )

        connection.commit()
        return cursor.rowcount
