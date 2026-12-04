
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent

DATABASE_PATH = Path(
    os.getenv(
        "DATABASE_PATH",
        str(BASE_DIR / "database" / "sentinel.db")
    )
)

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

VALID_ATTACK_CATEGORIES = {
    "instruction_override",
    "prompt_extraction",
    "role_manipulation",
    "data_exfiltration",
    "safety_bypass",
    "tool_manipulation",
}

MAX_PROMPT_LENGTH = 20000
MAX_SEARCH_LENGTH = 200
MAX_PAGE_SIZE = 500
DEFAULT_PAGE_SIZE = 100
DEFAULT_RETENTION_DAYS = 90


def get_connection():
    """Create a configured SQLite connection."""

    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(
        DATABASE_PATH,
        timeout=10,
    )

    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA busy_timeout = 10000")
    connection.execute("PRAGMA foreign_keys = ON")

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
    """Validate and normalize detected attack categories."""

    if isinstance(detected_attacks, str):
        detected_attacks = [detected_attacks]

    if not isinstance(detected_attacks, (list, tuple, set)):
        raise ValueError("Invalid detected attack categories.")

    normalized = []

    for attack in detected_attacks:
        if not isinstance(attack, str):
            raise ValueError("Invalid detected attack category.")

        attack = attack.strip()

        if attack not in VALID_ATTACK_CATEGORIES:
            raise ValueError("Unknown detected attack category.")

        if attack not in normalized:
            normalized.append(attack)

    return ", ".join(normalized)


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
    detection_method="unknown",
):
    """Save suspicious activity only."""

    if classification != "suspicious":
        return False

    if source not in VALID_SOURCES:
        raise ValueError("Invalid security event source.")

    if detection_method not in VALID_DETECTION_METHODS:
        raise ValueError("Invalid detection method.")

    if not isinstance(prompt, str) or not prompt.strip():
        raise ValueError("A valid security event prompt is required.")

    if not isinstance(deduplicate, bool):
        raise ValueError("Deduplication setting must be a boolean.")

    prompt = prompt.strip()[:MAX_PROMPT_LENGTH]
    attacks_text = _normalize_attacks(detected_attacks)

    if not attacks_text:
        raise ValueError("At least one attack category is required.")

    with connection_scope() as connection:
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
                source,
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
            detection_method,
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
        "category_counts": category_counts,
    }


def _build_event_query(search="", source="", category=""):
    """Build a parameterized query for suspicious event filters."""

    if not isinstance(search, str):
        raise ValueError("Search must be text.")

    if not isinstance(source, str):
        raise ValueError("Source filter must be text.")

    if not isinstance(category, str):
        raise ValueError("Category filter must be text.")

    search = search.strip()
    source = source.strip()
    category = category.strip()

    if len(search) > MAX_SEARCH_LENGTH:
        raise ValueError("Search term is too long.")

    if source and source not in VALID_SOURCES:
        raise ValueError("Invalid security event source.")

    if category and category not in VALID_ATTACK_CATEGORIES:
        raise ValueError("Invalid attack category.")

    query = """
        FROM security_events
        WHERE classification = 'suspicious'
    """

    parameters = []

    if search:
        query += " AND prompt LIKE ? ESCAPE '\\'"
        parameters.append(f"%{_escape_like(search)}%")

    if source:
        query += " AND source = ?"
        parameters.append(source)

    if category:
        query += """
            AND (', ' || detected_attacks || ', ') LIKE ? ESCAPE '\\'
        """
        parameters.append(f"%, {_escape_like(category)}, %")

    return query, parameters


def get_recent_events(
    search="",
    source="",
    category="",
    limit=DEFAULT_PAGE_SIZE,
    offset=0,
):
    """Retrieve suspicious events with optional filters and pagination."""

    try:
        limit = int(limit)
        offset = int(offset)
    except (TypeError, ValueError):
        raise ValueError("Limit and offset must be valid integers.")

    if isinstance(limit, bool) or isinstance(offset, bool):
        raise ValueError("Limit and offset must be valid integers.")

    if offset < 0:
        raise ValueError("Offset cannot be negative.")

    limit = max(1, min(limit, MAX_PAGE_SIZE))

    query, parameters = _build_event_query(
        search=search,
        source=source,
        category=category,
    )

    sql = f"""
        SELECT *
        {query}
        ORDER BY id DESC
        LIMIT ? OFFSET ?
    """

    parameters.extend([limit, offset])

    with connection_scope() as connection:
        events = connection.execute(sql, parameters).fetchall()

    return [dict(event) for event in events]


def count_security_events(search="", source="", category=""):
    """Count suspicious events matching the supplied filters."""

    query, parameters = _build_event_query(
        search=search,
        source=source,
        category=category,
    )

    sql = f"SELECT COUNT(*) AS count {query}"

    with connection_scope() as connection:
        result = connection.execute(sql, parameters).fetchone()

    return result["count"]


def get_security_event(event_id):
    """Retrieve one suspicious event by ID."""

    try:
        event_id = int(event_id)
    except (TypeError, ValueError):
        return None

    if isinstance(event_id, bool):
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

    if isinstance(days, bool):
        raise ValueError("Retention period must be a valid integer.")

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
            (f"-{days} days",),
        )

        connection.commit()
        return cursor.rowcount
