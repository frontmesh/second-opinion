"""SQLite persistence for Second Opinion cases."""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import closing
from pathlib import Path
from typing import Any


class CaseStore:
    """One authoritative store for case records.

    The full case document lives in ``case_json``. Indexed columns exist only
    for listing and ordering; they are written from the same case document.
    """

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self._lock = threading.Lock()

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def init(self) -> None:
        with self._lock, closing(self._connect()) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS cases (
                    id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    message TEXT NOT NULL,
                    case_json TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_cases_created_at "
                "ON cases (created_at DESC)"
            )
            conn.commit()

    def save(self, case: dict[str, Any]) -> None:
        payload = json.dumps(case, ensure_ascii=False, sort_keys=True)
        with self._lock, closing(self._connect()) as conn:
            conn.execute(
                "INSERT INTO cases (id, created_at, verdict, message, case_json) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    case["id"],
                    case["created_at"],
                    case["verdict"],
                    case["message"],
                    payload,
                ),
            )
            conn.commit()

    def get(self, case_id: str) -> dict[str, Any] | None:
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT case_json FROM cases WHERE id = ?", (case_id,)
            ).fetchone()
        if row is None:
            return None
        return json.loads(row["case_json"])

    def update(self, case_id: str, **fields: Any) -> dict[str, Any] | None:
        """Read, merge fields into the case document, and write it back."""
        with self._lock, closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT case_json FROM cases WHERE id = ?", (case_id,)
            ).fetchone()
            if row is None:
                return None
            case = json.loads(row["case_json"])
            case.update(fields)
            conn.execute(
                "UPDATE cases SET case_json = ?, verdict = ? WHERE id = ?",
                (
                    json.dumps(case, ensure_ascii=False, sort_keys=True),
                    case["verdict"],
                    case_id,
                ),
            )
            conn.commit()
        return case

    def list_recent(self, limit: int = 50) -> list[dict[str, Any]]:
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT id, created_at, verdict, message FROM cases "
                "ORDER BY created_at DESC, id DESC LIMIT ?",
                (max(1, limit),),
            ).fetchall()
        return [dict(row) for row in rows]
