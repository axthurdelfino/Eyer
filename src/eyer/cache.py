"""Local SQLite TTL cache for OSV and package registry lookups."""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any


class LocalCache:
    """Lightweight SQLite key-value cache with TTL expiration."""

    def __init__(self, db_path: Path | None = None, ttl_seconds: int = 86400) -> None:
        self.db_path = db_path or (Path.home() / ".cache" / "eyer" / "cache.db")
        self.ttl_seconds = ttl_seconds
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _init_db(self) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS cache (
                    namespace TEXT NOT NULL,
                    key TEXT NOT NULL,
                    value TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    PRIMARY KEY (namespace, key)
                )
                """
            )

    def get(self, namespace: str, key: str) -> Any | None:
        now = time.time()
        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute(
                "SELECT value, expires_at FROM cache WHERE namespace = ? AND key = ?",
                (namespace, key),
            ).fetchone()
            if not row:
                return None
            value_json, expires_at = row
            if expires_at < now:
                conn.execute(
                    "DELETE FROM cache WHERE namespace = ? AND key = ?",
                    (namespace, key),
                )
                return None
            return json.loads(value_json)

    def set(self, namespace: str, key: str, value: Any, ttl_seconds: int | None = None) -> None:
        ttl = self.ttl_seconds if ttl_seconds is None else ttl_seconds
        expires_at = time.time() + ttl
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO cache (namespace, key, value, expires_at)
                VALUES (?, ?, ?, ?)
                """,
                (namespace, key, json.dumps(value), expires_at),
            )
