"""SQLite persistence and atomic detection rules."""

from __future__ import annotations

import sqlite3
import uuid
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from services.common.clock import add_seconds, to_iso
from services.detector.models import EventData

SCHEMA_VERSION = "1"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS send_records (
    record_id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    used_by_event_id TEXT,
    expected_source_ip TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_records_window
    ON send_records(expires_at, used_at);
CREATE INDEX IF NOT EXISTS idx_records_unused
    ON send_records(used_at, expires_at);

CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    received_at TEXT NOT NULL,
    stored_at TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    session_id TEXT NOT NULL,
    path TEXT NOT NULL,
    username TEXT,
    username_match INTEGER,
    password_match INTEGER,
    classification TEXT,
    record_id TEXT
);

CREATE INDEX IF NOT EXISTS idx_events_received ON events(received_at);
CREATE INDEX IF NOT EXISTS idx_events_session ON events(session_id, received_at);

CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    record_id TEXT,
    event_id TEXT,
    source_ip TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    acknowledged_at TEXT,
    cleared_at TEXT,
    message TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_alerts_misuse_event
    ON alerts(event_id) WHERE kind = 'bait_misuse';
CREATE UNIQUE INDEX IF NOT EXISTS idx_alerts_missing_record
    ON alerts(record_id) WHERE kind = 'bait_missing';
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status, kind);

CREATE TABLE IF NOT EXISTS heartbeats (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    received_at TEXT NOT NULL,
    source_ip TEXT
);

INSERT OR IGNORE INTO meta(key, value) VALUES ('schema_version', '1');
"""


@dataclass(frozen=True)
class EventResult:
    event_id: str
    duplicate: bool
    classification: str | None
    record_id: str | None = None


@dataclass(frozen=True)
class AlertRow:
    alert_id: str
    kind: str
    severity: str
    status: str
    record_id: str | None
    event_id: str | None
    source_ip: str | None
    created_at: str
    updated_at: str
    acknowledged_at: str | None
    cleared_at: str | None
    message: str


class DetectorStore:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)

    def initialize(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as conn:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.executescript(_SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.path), timeout=15.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 15000")
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    # ------------------------------------------------------------------
    # Records and heartbeats
    # ------------------------------------------------------------------
    def create_record(
        self,
        *,
        record_id: str,
        created_at: datetime,
        expires_at: datetime,
        expected_source_ip: str,
    ) -> None:
        with closing(self._connect()) as conn:
            conn.execute(
                """
                INSERT INTO send_records
                    (record_id, created_at, expires_at, used_at, used_by_event_id,
                     expected_source_ip)
                VALUES (?, ?, ?, NULL, NULL, ?)
                """,
                (
                    record_id,
                    to_iso(created_at),
                    to_iso(expires_at),
                    expected_source_ip,
                ),
            )

    def heartbeat(self, *, received_at: datetime, source_ip: str) -> None:
        with closing(self._connect()) as conn:
            conn.execute(
                """
                INSERT INTO heartbeats (id, received_at, source_ip)
                VALUES (1, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    received_at = excluded.received_at,
                    source_ip = excluded.source_ip
                """,
                (to_iso(received_at), source_ip),
            )

    def get_heartbeat(self) -> sqlite3.Row | None:
        with closing(self._connect()) as conn:
            return conn.execute("SELECT * FROM heartbeats WHERE id = 1").fetchone()

    # ------------------------------------------------------------------
    # Events and alerts
    # ------------------------------------------------------------------
    def process_event(
        self,
        event: EventData,
        *,
        now: datetime,
        early_tolerance_seconds: float,
        username_max_length: int,
        log_usernames: bool,
    ) -> EventResult:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            existing = conn.execute(
                "SELECT classification, record_id FROM events WHERE event_id = ?",
                (event.event_id,),
            ).fetchone()
            if existing is not None:
                conn.execute("COMMIT")
                return EventResult(
                    event_id=event.event_id,
                    duplicate=True,
                    classification=existing["classification"],
                    record_id=existing["record_id"],
                )

            classification: str | None = None
            record_id: str | None = None
            if event.kind == "login":
                classification, record_id = self._classify_login(
                    conn,
                    event,
                    now=now,
                    early_tolerance_seconds=early_tolerance_seconds,
                )

            stored_username = None
            if event.username is not None and (event.username_match or log_usernames):
                stored_username = event.username[:username_max_length]

            conn.execute(
                """
                INSERT INTO events
                    (event_id, kind, received_at, stored_at, source_ip, session_id,
                     path, username, username_match, password_match, classification,
                     record_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.event_id,
                    event.kind,
                    to_iso(event.received_at),
                    to_iso(now),
                    event.source_ip,
                    event.session_id,
                    event.path,
                    stored_username,
                    int(event.username_match),
                    int(event.password_match),
                    classification,
                    record_id,
                ),
            )

            if classification == "bait_misuse":
                self._insert_misuse_alert(conn, event, now)

            conn.execute("COMMIT")
            return EventResult(
                event_id=event.event_id,
                duplicate=False,
                classification=classification,
                record_id=record_id,
            )
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def _classify_login(
        self,
        conn: sqlite3.Connection,
        event: EventData,
        *,
        now: datetime,
        early_tolerance_seconds: float,
    ) -> tuple[str, str | None]:
        if not (event.username_match or event.password_match):
            return "probe", None
        if not (event.username_match and event.password_match):
            return "bait_misuse", None

        record_id = self._consume_record(
            conn,
            event,
            now=now,
            early_tolerance_seconds=early_tolerance_seconds,
        )
        if record_id is not None:
            return "expected", record_id
        return "bait_misuse", None

    def _consume_record(
        self,
        conn: sqlite3.Connection,
        event: EventData,
        *,
        now: datetime,
        early_tolerance_seconds: float,
    ) -> str | None:
        lower = to_iso(event.received_at)
        upper = to_iso(add_seconds(event.received_at, early_tolerance_seconds))
        row = conn.execute(
            """
            SELECT record_id
            FROM send_records
            WHERE used_at IS NULL
              AND expected_source_ip = ?
              AND created_at <= ?
              AND expires_at >= ?
            ORDER BY created_at ASC
            LIMIT 1
            """,
            (event.source_ip, upper, lower),
        ).fetchone()
        if row is None:
            return None

        record_id = str(row["record_id"])
        updated = conn.execute(
            """
            UPDATE send_records
            SET used_at = ?, used_by_event_id = ?
            WHERE record_id = ? AND used_at IS NULL
            """,
            (to_iso(now), event.event_id, record_id),
        )
        if updated.rowcount != 1:
            return None

        conn.execute(
            """
            UPDATE alerts
            SET status = 'cleared', cleared_at = ?, updated_at = ?
            WHERE kind = 'bait_missing'
              AND record_id = ?
              AND status IN ('active', 'acknowledged')
            """,
            (to_iso(now), to_iso(now), record_id),
        )
        return record_id

    def _insert_misuse_alert(
        self,
        conn: sqlite3.Connection,
        event: EventData,
        now: datetime,
    ) -> None:
        conn.execute(
            """
            INSERT OR IGNORE INTO alerts
                (alert_id, kind, severity, status, record_id, event_id, source_ip,
                 created_at, updated_at, acknowledged_at, cleared_at, message)
            VALUES (?, 'bait_misuse', 'critical', 'active', NULL, ?, ?, ?, ?, NULL,
                    NULL, ?)
            """,
            (
                uuid.uuid4().hex,
                event.event_id,
                event.source_ip,
                to_iso(now),
                to_iso(now),
                "Bait credential used outside an expected send.",
            ),
        )

    def create_missing_alerts(self, *, now: datetime, missing_after_seconds: float) -> int:
        threshold = to_iso(add_seconds(now, -missing_after_seconds))
        conn = self._connect()
        created = 0
        try:
            conn.execute("BEGIN IMMEDIATE")
            rows = conn.execute(
                """
                SELECT record_id, expected_source_ip, expires_at
                FROM send_records
                WHERE used_at IS NULL AND expires_at <= ?
                """,
                (threshold,),
            ).fetchall()
            for row in rows:
                cursor = conn.execute(
                    """
                    INSERT OR IGNORE INTO alerts
                        (alert_id, kind, severity, status, record_id, event_id,
                         source_ip, created_at, updated_at, acknowledged_at,
                         cleared_at, message)
                    VALUES (?, 'bait_missing', 'warning', 'active', ?, NULL, ?, ?, ?,
                            NULL, NULL, ?)
                    """,
                    (
                        uuid.uuid4().hex,
                        row["record_id"],
                        row["expected_source_ip"],
                        to_iso(now),
                        to_iso(now),
                        "No expected bait login arrived for a send record.",
                    ),
                )
                created += max(cursor.rowcount, 0)
            conn.execute("COMMIT")
            return created
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def acknowledge_alert(self, alert_id: str, *, now: datetime) -> str:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT status FROM alerts WHERE alert_id = ?", (alert_id,)
            ).fetchone()
            if row is None:
                conn.execute("ROLLBACK")
                return "not_found"
            current = str(row["status"])
            if current == "active":
                conn.execute(
                    """
                    UPDATE alerts
                    SET status = 'acknowledged', acknowledged_at = ?, updated_at = ?
                    WHERE alert_id = ?
                    """,
                    (to_iso(now), to_iso(now), alert_id),
                )
                conn.execute("COMMIT")
                return "acknowledged"
            conn.execute("COMMIT")
            return current
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def acknowledge_all_active(self, *, now: datetime, kind: str | None = None) -> int:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            if kind is None:
                cursor = conn.execute(
                    """
                    UPDATE alerts
                    SET status = 'acknowledged', acknowledged_at = ?, updated_at = ?
                    WHERE status = 'active'
                    """,
                    (to_iso(now), to_iso(now)),
                )
            else:
                cursor = conn.execute(
                    """
                    UPDATE alerts
                    SET status = 'acknowledged', acknowledged_at = ?, updated_at = ?
                    WHERE status = 'active' AND kind = ?
                    """,
                    (to_iso(now), to_iso(now), kind),
                )
            conn.execute("COMMIT")
            return max(cursor.rowcount, 0)
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def list_alerts(
        self,
        *,
        status: str | None = None,
        kind: str | None = None,
        limit: int = 100,
    ) -> list[AlertRow]:
        clauses: list[str] = []
        params: list[object] = []
        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        if kind is not None:
            clauses.append("kind = ?")
            params.append(kind)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, min(limit, 1000)))
        with closing(self._connect()) as conn:
            rows = conn.execute(
                f"""
                SELECT alert_id, kind, severity, status, record_id, event_id,
                       source_ip, created_at, updated_at, acknowledged_at,
                       cleared_at, message
                FROM alerts
                {where}
                ORDER BY created_at DESC
                LIMIT ?
                """,
                params,
            ).fetchall()
        return [
            AlertRow(
                alert_id=row["alert_id"],
                kind=row["kind"],
                severity=row["severity"],
                status=row["status"],
                record_id=row["record_id"],
                event_id=row["event_id"],
                source_ip=row["source_ip"],
                created_at=row["created_at"],
                updated_at=row["updated_at"],
                acknowledged_at=row["acknowledged_at"],
                cleared_at=row["cleared_at"],
                message=row["message"],
            )
            for row in rows
        ]

    def get_alert_counts(self) -> dict[tuple[str, str, str], int]:
        with closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT kind, severity, status, COUNT(*) AS count
                FROM alerts
                GROUP BY kind, severity, status
                """
            ).fetchall()
        return {(row["kind"], row["severity"], row["status"]): int(row["count"]) for row in rows}

    def count_pending_missing(self, *, now: datetime, missing_after_seconds: float) -> int:
        threshold = to_iso(add_seconds(now, -missing_after_seconds))
        with closing(self._connect()) as conn:
            row = conn.execute(
                """
                SELECT COUNT(*) AS count
                FROM send_records
                WHERE used_at IS NULL AND expires_at <= ?
                """,
                (threshold,),
            ).fetchone()
        return int(row["count"]) if row is not None else 0

    # ------------------------------------------------------------------
    # Read helpers used by tests and the CLI
    # ------------------------------------------------------------------
    def get_record(self, record_id: str) -> sqlite3.Row | None:
        with closing(self._connect()) as conn:
            return conn.execute(
                "SELECT * FROM send_records WHERE record_id = ?", (record_id,)
            ).fetchone()

    def get_event(self, event_id: str) -> sqlite3.Row | None:
        with closing(self._connect()) as conn:
            return conn.execute("SELECT * FROM events WHERE event_id = ?", (event_id,)).fetchone()

    def get_events_for_session(self, session_id: str) -> list[sqlite3.Row]:
        with closing(self._connect()) as conn:
            return conn.execute(
                """
                SELECT * FROM events
                WHERE session_id = ?
                ORDER BY received_at ASC, event_id ASC
                """,
                (session_id,),
            ).fetchall()

    def ping(self) -> bool:
        with closing(self._connect()) as conn:
            row = conn.execute("SELECT 1 AS ok").fetchone()
        return bool(row and row["ok"] == 1)
