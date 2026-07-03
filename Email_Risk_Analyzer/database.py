"""
database.py
============
Lightweight SQLite persistence layer for storing analysis history.

Using the standard library's sqlite3 module keeps the project dependency
-free for storage while still providing real querying, filtering, and
deletion capabilities for the Reports page.
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional


SCHEMA = """
CREATE TABLE IF NOT EXISTS analyses (
    id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    subject TEXT,
    sender TEXT,
    score INTEGER NOT NULL,
    verdict TEXT NOT NULL,
    confidence INTEGER,
    threat_count INTEGER,
    link_count INTEGER,
    word_count INTEGER,
    raw_text_preview TEXT,
    full_result_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_verdict ON analyses (verdict);
CREATE INDEX IF NOT EXISTS idx_timestamp ON analyses (timestamp);
"""


class Database:
    """Small wrapper around sqlite3 for analysis history persistence."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _initialize(self) -> None:
        with self._connect() as conn:
            conn.executescript(SCHEMA)

    # ------------------------------------------------------------------ #
    def save_analysis(self, result: Dict[str, Any]) -> None:
        """Persist a full analysis result dictionary."""
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO analyses
                (id, timestamp, subject, sender, score, verdict, confidence,
                 threat_count, link_count, word_count, raw_text_preview, full_result_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result["report_id"],
                    result["timestamp"],
                    result.get("subject", ""),
                    result.get("sender", ""),
                    result["score"],
                    result["verdict"],
                    result.get("confidence", 0),
                    result.get("threat_count", 0),
                    result.get("link_count", 0),
                    result.get("word_count", 0),
                    result.get("raw_text_preview", ""),
                    json.dumps(result),
                ),
            )

    def get_all(self, limit: Optional[int] = None) -> List[Dict[str, Any]]:
        query = "SELECT * FROM analyses ORDER BY timestamp DESC"
        if limit:
            query += f" LIMIT {int(limit)}"
        with self._connect() as conn:
            rows = conn.execute(query).fetchall()
        return [self._row_to_summary(r) for r in rows]

    def get_by_id(self, report_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM analyses WHERE id = ?", (report_id,)
            ).fetchone()
        if not row:
            return None
        return json.loads(row["full_result_json"])

    def delete_by_id(self, report_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM analyses WHERE id = ?", (report_id,))
        return cur.rowcount > 0

    def delete_all(self) -> int:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM analyses")
        return cur.rowcount

    def search(self, query: str = "", verdict_filter: str = "") -> List[Dict[str, Any]]:
        sql = "SELECT * FROM analyses WHERE 1=1"
        params: List[Any] = []
        if query:
            sql += " AND (subject LIKE ? OR sender LIKE ? OR raw_text_preview LIKE ?)"
            like = f"%{query}%"
            params.extend([like, like, like])
        if verdict_filter and verdict_filter.lower() != "all":
            sql += " AND verdict = ?"
            params.append(verdict_filter)
        sql += " ORDER BY timestamp DESC"
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [self._row_to_summary(r) for r in rows]

    def get_statistics(self) -> Dict[str, Any]:
        with self._connect() as conn:
            total = conn.execute("SELECT COUNT(*) c FROM analyses").fetchone()["c"]
            safe = conn.execute("SELECT COUNT(*) c FROM analyses WHERE verdict='Safe'").fetchone()["c"]
            suspicious = conn.execute("SELECT COUNT(*) c FROM analyses WHERE verdict='Suspicious'").fetchone()["c"]
            high_risk = conn.execute("SELECT COUNT(*) c FROM analyses WHERE verdict='High Risk'").fetchone()["c"]
            avg_score_row = conn.execute("SELECT AVG(score) a FROM analyses").fetchone()
            avg_score = round(avg_score_row["a"], 1) if avg_score_row["a"] is not None else 0
        return {
            "total": total,
            "safe": safe,
            "suspicious": suspicious,
            "high_risk": high_risk,
            "average_score": avg_score,
        }

    @staticmethod
    def _row_to_summary(row: sqlite3.Row) -> Dict[str, Any]:
        return {
            "id": row["id"],
            "timestamp": row["timestamp"],
            "subject": row["subject"],
            "sender": row["sender"],
            "score": row["score"],
            "verdict": row["verdict"],
            "confidence": row["confidence"],
            "threat_count": row["threat_count"],
            "link_count": row["link_count"],
            "word_count": row["word_count"],
            "raw_text_preview": row["raw_text_preview"],
        }
