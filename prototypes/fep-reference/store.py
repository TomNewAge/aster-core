"""Small SQLite store for the ASTER-CORE FEP reference server."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _utc_timestamp(value: str) -> str:
    """Return an RFC 3339 timestamp in a sortable UTC representation."""
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("Timestamp must include a timezone")
    return parsed.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


class RecordStore:
    def __init__(self, database: str | Path):
        self.database = str(database)
        Path(self.database).parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS records (
                    record_key TEXT PRIMARY KEY,
                    record_id TEXT NOT NULL UNIQUE,
                    record_type TEXT NOT NULL,
                    visibility TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    revision INTEGER NOT NULL DEFAULT 1,
                    body TEXT NOT NULL
                )
            """)
            db.execute("CREATE INDEX IF NOT EXISTS idx_records_updated ON records(updated_at, record_key)")
            db.execute("CREATE INDEX IF NOT EXISTS idx_records_type_visibility ON records(record_type, visibility)")
            db.execute("""
                CREATE TABLE IF NOT EXISTS record_changes (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    record_key TEXT NOT NULL, record_id TEXT NOT NULL, record_type TEXT NOT NULL,
                    operation TEXT NOT NULL, revision INTEGER NOT NULL, updated_at TEXT NOT NULL
                )
            """)

    def connect(self):
        db = sqlite3.connect(self.database, timeout=10)
        db.row_factory = sqlite3.Row
        return db

    def put(self, record_key: str, record: dict[str, Any]) -> None:
        record = dict(record)
        record["updated_at"] = _utc_timestamp(record["updated_at"])
        with self.connect() as db:
            previous = db.execute("SELECT visibility FROM records WHERE record_key=?", (record_key,)).fetchone()
            db.execute("""
                INSERT INTO records(record_key, record_id, record_type, visibility, updated_at, revision, body)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(record_key) DO UPDATE SET
                    record_id=excluded.record_id,
                    record_type=excluded.record_type,
                    visibility=excluded.visibility,
                    updated_at=excluded.updated_at,
                    revision=excluded.revision,
                    body=excluded.body
            """, (
                record_key, record["id"], record["type"], record["visibility"],
                record["updated_at"], record.get("revision", 1),
                json.dumps(record, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
            ))
            was_public = previous is not None and previous["visibility"] == "public"
            is_public = record["visibility"] == "public"
            if was_public or is_public:
                operation = "withdrawn" if record.get("status") == "withdrawn" else ("removed" if was_public and not is_public else "upsert")
                db.execute("INSERT INTO record_changes(record_key, record_id, record_type, operation, revision, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
                           (record_key, record["id"], record["type"], operation, record.get("revision", 1), record["updated_at"]))

    def list_changes(self, after_sequence=0, limit=25):
        with self.connect() as db:
            rows = db.execute("SELECT sequence, record_key, record_id, record_type, operation, revision, updated_at FROM record_changes WHERE sequence > ? ORDER BY sequence ASC LIMIT ?", (after_sequence, limit + 1)).fetchall()
        return [dict(row) for row in rows]

    def get(self, record_key: str):
        with self.connect() as db:
            row = db.execute("SELECT body FROM records WHERE record_key=?", (record_key,)).fetchone()
        return json.loads(row["body"]) if row else None

    def list_public(self, record_type=None, updated_since=None, limit=25, after_key=None):
        clauses = ["visibility = 'public'", "json_extract(body, '$.status') != 'withdrawn'"]
        params: list[Any] = []
        if record_type:
            clauses.append("record_type = ?")
            params.append(record_type)
        if updated_since:
            clauses.append("updated_at > ?")
            params.append(_utc_timestamp(updated_since))
        if after_key:
            clauses.append("record_key > ?")
            params.append(after_key)
        params.append(limit + 1)
        query = (
            "SELECT record_key, record_id, record_type, updated_at FROM records WHERE "
            + " AND ".join(clauses)
            + " ORDER BY record_key ASC LIMIT ?"
        )
        with self.connect() as db:
            rows = db.execute(query, params).fetchall()
        return [dict(row) for row in rows]
