import os
import sqlite3
from datetime import datetime, timezone


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE_PATH = os.path.join(
    BASE_DIR,
    "database",
    "cyberscope.db"
)


def get_connection():
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def initialize_investigation_tables():
    os.makedirs(os.path.dirname(DATABASE_PATH), exist_ok=True)

    with get_connection() as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS investigation_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                investigation_id INTEGER NOT NULL,
                event_id INTEGER NOT NULL,
                linked_at TEXT NOT NULL,
                UNIQUE(investigation_id, event_id),
                FOREIGN KEY(investigation_id)
                    REFERENCES investigations(id)
                    ON DELETE CASCADE,
                FOREIGN KEY(event_id)
                    REFERENCES security_events(id)
                    ON DELETE CASCADE
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS investigation_notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                investigation_id INTEGER NOT NULL,
                note TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY(investigation_id)
                    REFERENCES investigations(id)
                    ON DELETE CASCADE
            )
        """)

        connection.commit()


def create_investigation(title, description, priority):

    created_at = datetime.now(timezone.utc).isoformat()

    with get_connection() as connection:

        cursor = connection.execute("""
            INSERT INTO investigations (
                title,
                description,
                priority,
                status,
                created_at
            )
            VALUES (?, ?, ?, 'Open', ?)
        """, (
            title,
            description,
            priority,
            created_at
        ))

        connection.commit()

        return cursor.lastrowid


def get_investigation(investigation_id):

    with get_connection() as connection:

        return connection.execute("""
            SELECT *
            FROM investigations
            WHERE id = ?
        """, (investigation_id,)).fetchone()


def get_investigation_events(investigation_id):

    with get_connection() as connection:

        return connection.execute("""
            SELECT
                security_events.*,
                investigation_events.linked_at
            FROM investigation_events
            JOIN security_events
                ON investigation_events.event_id = security_events.id
            WHERE investigation_events.investigation_id = ?
            ORDER BY security_events.event_time ASC
        """, (investigation_id,)).fetchall()


def get_available_events(investigation_id):

    with get_connection() as connection:

        return connection.execute("""
            SELECT *
            FROM security_events
            WHERE id NOT IN (
                SELECT event_id
                FROM investigation_events
                WHERE investigation_id = ?
            )
            ORDER BY event_time DESC
        """, (investigation_id,)).fetchall()


def link_event(investigation_id, event_id):

    linked_at = datetime.now(timezone.utc).isoformat()

    with get_connection() as connection:

        case_exists = connection.execute("""
            SELECT id
            FROM investigations
            WHERE id = ?
        """, (investigation_id,)).fetchone()

        event_exists = connection.execute("""
            SELECT id
            FROM security_events
            WHERE id = ?
        """, (event_id,)).fetchone()

        if not case_exists:
            raise ValueError("Investigation case was not found.")

        if not event_exists:
            raise ValueError("Security event was not found.")

        connection.execute("""
            INSERT OR IGNORE INTO investigation_events (
                investigation_id,
                event_id,
                linked_at
            )
            VALUES (?, ?, ?)
        """, (
            investigation_id,
            event_id,
            linked_at
        ))

        connection.commit()


def add_investigation_note(investigation_id, note):

    created_at = datetime.now(timezone.utc).isoformat()

    with get_connection() as connection:

        case_exists = connection.execute("""
            SELECT id
            FROM investigations
            WHERE id = ?
        """, (investigation_id,)).fetchone()

        if not case_exists:
            raise ValueError("Investigation case was not found.")

        connection.execute("""
            INSERT INTO investigation_notes (
                investigation_id,
                note,
                created_at
            )
            VALUES (?, ?, ?)
        """, (
            investigation_id,
            note,
            created_at
        ))

        connection.commit()


def get_investigation_notes(investigation_id):

    with get_connection() as connection:

        return connection.execute("""
            SELECT *
            FROM investigation_notes
            WHERE investigation_id = ?
            ORDER BY created_at DESC
        """, (investigation_id,)).fetchall()


def update_investigation_status(investigation_id, status):

    allowed_statuses = {
        "Open",
        "In Progress",
        "Closed"
    }

    if status not in allowed_statuses:
        raise ValueError("Invalid investigation status.")

    with get_connection() as connection:

        cursor = connection.execute("""
            UPDATE investigations
            SET status = ?
            WHERE id = ?
        """, (
            status,
            investigation_id
        ))

        connection.commit()

        if cursor.rowcount == 0:
            raise ValueError("Investigation case was not found.")