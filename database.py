from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path(__file__).parent / "scan_history.db"


def _connect():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_db():
    with _connect() as db:
        db.execute("""CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            label TEXT NOT NULL,
            risk REAL NOT NULL,
            mode TEXT NOT NULL,
            scanned_at TEXT NOT NULL
        )""")


def save_scan(url: str, result: dict):
    with _connect() as db:
        db.execute("INSERT INTO scans(url,label,risk,mode,scanned_at) VALUES(?,?,?,?,?)",
                    (url, result["label"], result["risk"], result["mode"],
                     datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")))


def summary() -> dict[str, int]:
    with _connect() as db:
        rows = db.execute("SELECT label, COUNT(*) AS n FROM scans GROUP BY label").fetchall()
    values = {row["label"]: row["n"] for row in rows}
    return {"total": sum(values.values()), "safe": values.get("Likely safe", 0),
            "phishing": values.get("Phishing", 0) + values.get("Suspicious", 0)}


def get_history(limit: int = 10) -> list[dict]:
    with _connect() as db:
        rows = db.execute("SELECT url AS URL, label AS Result, risk AS Risk, mode AS Mode, scanned_at AS 'Scanned at' "
                          "FROM scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(row) for row in rows]
