import sqlite3
from pathlib import Path
from datetime import datetime, timezone


# --------------------------------------------------
# PROJECT PATHS
# --------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent
DATABASE_DIR = BASE_DIR / "database"
DATABASE_PATH = DATABASE_DIR / "cyberscope.db"


# --------------------------------------------------
# DATABASE CONNECTION
# --------------------------------------------------

def get_db_connection():
    """Open a connection to the CyberScope SQLite database."""

    DATABASE_DIR.mkdir(exist_ok=True)

    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row

    return connection


# --------------------------------------------------
# DATABASE INITIALIZATION
# --------------------------------------------------

def init_db():
    """Create database tables and initial training records."""

    connection = get_db_connection()

    try:
        cursor = connection.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_time TEXT NOT NULL,
                source TEXT NOT NULL,
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                description TEXT NOT NULL,
                source_ip TEXT,
                status TEXT NOT NULL DEFAULT 'New'
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS investigations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                description TEXT,
                priority TEXT NOT NULL DEFAULT 'Medium',
                status TEXT NOT NULL DEFAULT 'Open',
                created_at TEXT NOT NULL
            )
        """)

        cursor.execute(
            "SELECT COUNT(*) FROM security_events"
        )

        event_count = cursor.fetchone()[0]

        if event_count == 0:

            current_time = datetime.now(
                timezone.utc
            ).isoformat(timespec="seconds")

            sample_events = [
                (
                    current_time,
                    "Windows Training VM",
                    "Login Activity",
                    "Low",
                    "Successful login in the training environment.",
                    "192.0.2.10",
                    "Reviewed"
                ),
                (
                    current_time,
                    "Windows Training VM",
                    "Authentication",
                    "Medium",
                    "Multiple unsuccessful login attempts in a training scenario.",
                    "192.0.2.20",
                    "New"
                ),
                (
                    current_time,
                    "Linux Training VM",
                    "System Activity",
                    "Low",
                    "A system service was started.",
                    "192.0.2.30",
                    "Reviewed"
                ),
                (
                    current_time,
                    "Web Application Lab",
                    "Application Alert",
                    "High",
                    "A simulated application security alert requires review.",
                    "192.0.2.40",
                    "New"
                ),
                (
                    current_time,
                    "Windows Training VM",
                    "Account Activity",
                    "Critical",
                    "A simulated high-priority account security event.",
                    "192.0.2.50",
                    "New"
                )
            ]

            cursor.executemany("""
                INSERT INTO security_events (
                    event_time,
                    source,
                    event_type,
                    severity,
                    description,
                    source_ip,
                    status
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, sample_events)

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# Keep the old function name available for compatibility.
def initialize_database():
    """Backward-compatible database initialization function."""

    init_db()


# --------------------------------------------------
# DASHBOARD STATISTICS
# --------------------------------------------------

def get_dashboard_stats():
    """Return live dashboard statistics from SQLite."""

    connection = get_db_connection()

    try:
        total_events = connection.execute("""
            SELECT COUNT(*)
            FROM security_events
        """).fetchone()[0]

        suspicious_events = connection.execute("""
            SELECT COUNT(*)
            FROM security_events
            WHERE severity IN ('High', 'Critical')
        """).fetchone()[0]

        open_cases = connection.execute("""
            SELECT COUNT(*)
            FROM investigations
            WHERE status = 'Open'
        """).fetchone()[0]

        return {
            "total_events": total_events,
            "suspicious_events": suspicious_events,
            "open_cases": open_cases
        }

    finally:
        connection.close()


# --------------------------------------------------
# RECENT EVENTS
# --------------------------------------------------

def get_recent_events(limit=5):
    """Return the latest security events."""

    connection = get_db_connection()

    try:
        return connection.execute("""
            SELECT *
            FROM security_events
            ORDER BY id DESC
            LIMIT ?
        """, (limit,)).fetchall()

    finally:
        connection.close()


# --------------------------------------------------
# EVENT EXPLORER
# --------------------------------------------------

def get_all_events(search="", severity=""):
    """Retrieve events with optional search and severity filters."""

    connection = get_db_connection()

    try:
        query = """
            SELECT *
            FROM security_events
            WHERE 1=1
        """

        parameters = []

        if search:
            query += """
                AND (
                    event_type LIKE ?
                    OR source LIKE ?
                    OR description LIKE ?
                    OR source_ip LIKE ?
                )
            """

            term = f"%{search}%"

            parameters.extend([
                term,
                term,
                term,
                term
            ])

        if severity:
            query += " AND severity = ?"
            parameters.append(severity)

        query += " ORDER BY id DESC"

        return connection.execute(
            query,
            parameters
        ).fetchall()

    finally:
        connection.close()


# --------------------------------------------------
# IMPORT SECURITY EVENTS
# --------------------------------------------------

def insert_events(events):
    """Insert validated event records into SQLite."""

    connection = get_db_connection()

    try:
        connection.executemany("""
            INSERT INTO security_events (
                event_time,
                source,
                event_type,
                severity,
                description,
                source_ip,
                status
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, [
            (
                event["event_time"],
                event["source"],
                event["event_type"],
                event["severity"],
                event["description"],
                event["source_ip"],
                event["status"]
            )
            for event in events
        ])

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# --------------------------------------------------
# INVESTIGATIONS
# --------------------------------------------------

def get_all_investigations():
    """Return all stored investigation cases."""

    connection = get_db_connection()

    try:
        return connection.execute("""
            SELECT *
            FROM investigations
            ORDER BY id DESC
        """).fetchall()

    finally:
        connection.close()