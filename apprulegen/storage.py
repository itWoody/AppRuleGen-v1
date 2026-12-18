"""Хранилище данных СЗИ (SQLite 3, режим WAL). ТЗ п. 4.3.2."""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import threading
from typing import Any, Iterable, Iterator

from .config import Settings
from .util import now_ts

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS hosts (id INTEGER PRIMARY KEY, name TEXT UNIQUE, os TEXT, added_at REAL);
CREATE TABLE IF NOT EXISTS apps (id INTEGER PRIMARY KEY, name TEXT UNIQUE, install_dir TEXT, version TEXT,
    publisher TEXT, source TEXT);
CREATE TABLE IF NOT EXISTS sessions (id INTEGER PRIMARY KEY, kind TEXT, source TEXT, started_at REAL,
    finished_at REAL, scenario TEXT, note TEXT);
CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, session_id INTEGER, ts REAL, host TEXT,
    channel TEXT, event_id INTEGER, record_id INTEGER, fields TEXT, norm TEXT, subjects TEXT,
    scenario TEXT, split TEXT);
CREATE INDEX IF NOT EXISTS ix_events_session ON events(session_id);
CREATE INDEX IF NOT EXISTS ix_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS ix_events_split ON events(split);
CREATE TABLE IF NOT EXISTS bookmarks (host TEXT, channel TEXT, record_id INTEGER, PRIMARY KEY(host, channel));
CREATE TABLE IF NOT EXISTS identities (pseudonym TEXT PRIMARY KEY, protected_name BLOB, created_at REAL);
CREATE TABLE IF NOT EXISTS models (id INTEGER PRIMARY KEY, version INTEGER, created_at REAL, frozen INTEGER,
    hash TEXT, params TEXT, stats TEXT);
CREATE TABLE IF NOT EXISTS model_items (model_id INTEGER, object TEXT, context TEXT, feature TEXT, value TEXT,
    count INTEGER, first_ts REAL, last_ts REAL, PRIMARY KEY(model_id, object, context, feature, value));
CREATE TABLE IF NOT EXISTS model_numeric (model_id INTEGER, object TEXT, context TEXT, feature TEXT,
    mean REAL, std REAL, n INTEGER, PRIMARY KEY(model_id, object, context, feature));
CREATE TABLE IF NOT EXISTS novelty (model_id INTEGER, window_start REAL, s_t REAL, new_count INTEGER,
    total INTEGER);
CREATE TABLE IF NOT EXISTS base_rules (id TEXT PRIMARY KEY, title TEXT, level TEXT, status TEXT, category TEXT,
    yaml TEXT, path TEXT, enabled INTEGER, loaded_at REAL, fp_train INTEGER, error TEXT);
CREATE TABLE IF NOT EXISTS filters (id TEXT PRIMARY KEY, rule_id TEXT, model_id INTEGER, yaml TEXT, fields TEXT,
    coverage REAL, width REAL, hits INTEGER, status TEXT, reason TEXT, hash TEXT, created_at REAL);
CREATE TABLE IF NOT EXISTS manual_rules (rule_id TEXT, model_id INTEGER, hits INTEGER, uncovered INTEGER,
    reason TEXT, PRIMARY KEY(rule_id, model_id));
CREATE TABLE IF NOT EXISTS gen_rules (id TEXT PRIMARY KEY, template INTEGER, object TEXT, context TEXT,
    model_id INTEGER, title TEXT, level TEXT, status TEXT, yaml TEXT, hash TEXT, created_at REAL,
    control_fp INTEGER);
CREATE TABLE IF NOT EXISTS candidates (model_id INTEGER, template INTEGER, object TEXT, context TEXT,
    feature TEXT, value TEXT, score REAL, event_id INTEGER);
CREATE TABLE IF NOT EXISTS validations (id INTEGER PRIMARY KEY, created_at REAL, model_id INTEGER, results TEXT);
CREATE TABLE IF NOT EXISTS labels (id INTEGER PRIMARY KEY, created_at REAL, rule_id TEXT, label TEXT,
    event_id INTEGER, note TEXT);
CREATE TABLE IF NOT EXISTS users (name TEXT PRIMARY KEY, salt BLOB, pwd_hash BLOB, role TEXT, failed INTEGER,
    locked INTEGER, created_at REAL);
CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY, ts REAL, user TEXT, action TEXT, details TEXT,
    prev_hash TEXT, hash TEXT);
"""


class Storage:
    """Обёртка над SQLite. Один экземпляр на проект; безопасна для фоновых потоков GUI."""

    def __init__(self, path: str):
        self.path = os.path.abspath(path)
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(self.path, check_same_thread=False, timeout=30)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    # ---------- базовые операции ----------
    def execute(self, sql: str, params: Iterable[Any] = ()) -> sqlite3.Cursor:
        with self._lock:
            cur = self.conn.execute(sql, tuple(params))
            self.conn.commit()
            return cur

    def executemany(self, sql: str, rows: Iterable[Iterable[Any]]) -> None:
        with self._lock:
            self.conn.executemany(sql, rows)
            self.conn.commit()

    def query(self, sql: str, params: Iterable[Any] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self.conn.execute(sql, tuple(params)).fetchall()

    def query_one(self, sql: str, params: Iterable[Any] = ()) -> sqlite3.Row | None:
        with self._lock:
            return self.conn.execute(sql, tuple(params)).fetchone()

    def close(self) -> None:
        with self._lock:
            self.conn.close()

    # ---------- meta / настройки ----------
    def get_meta(self, key: str, default: str | None = None) -> str | None:
        row = self.query_one("SELECT value FROM meta WHERE key=?", (key,))
        return row["value"] if row else default

    def set_meta(self, key: str, value: str) -> None:
        self.execute("INSERT OR REPLACE INTO meta(key, value) VALUES(?,?)", (key, value))

    def settings(self) -> Settings:
        text = self.get_meta("settings")
        return Settings.from_json(text) if text else Settings()

    def save_settings(self, s: Settings) -> None:
        self.set_meta("settings", s.to_json())

    # ---------- события ----------
    def new_session(self, kind: str, source: str, scenario: str | None = None, note: str = "") -> int:
        cur = self.execute("INSERT INTO sessions(kind, source, started_at, scenario, note) VALUES(?,?,?,?,?)",
                           (kind, source, now_ts(), scenario, note))
        return int(cur.lastrowid)

    def finish_session(self, session_id: int) -> None:
        self.execute("UPDATE sessions SET finished_at=? WHERE id=?", (now_ts(), session_id))

    def add_events(self, rows: list[tuple]) -> None:
        """rows: (session_id, ts, host, channel, event_id, record_id, fields, norm, subjects, scenario, split)"""
        self.executemany(
            "INSERT INTO events(session_id, ts, host, channel, event_id, record_id, fields, norm, subjects, "
            "scenario, split) VALUES(?,?,?,?,?,?,?,?,?,?,?)", rows)

    def iter_events(self, where: str = "1=1", params: Iterable[Any] = (), batch: int = 5000) -> Iterator[dict]:
        last = 0
        while True:
            rows = self.query(f"SELECT * FROM events WHERE id>? AND ({where}) ORDER BY id LIMIT {batch}",
                              (last, *params))
            if not rows:
                return
            for r in rows:
                last = r["id"]
                yield row_to_event(r)

    def iter_events_ordered(self, where: str = "1=1", params: Iterable[Any] = (), batch: int = 5000) -> Iterator[dict]:
        """Итерация событий в хронологическом порядке (пагинация по ключу (ts, id))."""
        last_ts, last_id = -1.0, 0
        while True:
            rows = self.query(f"SELECT * FROM events WHERE ({where}) AND (ts > ? OR (ts = ? AND id > ?)) "
                              f"ORDER BY ts, id LIMIT {batch}", (*params, last_ts, last_ts, last_id))
            if not rows:
                return
            for r in rows:
                last_ts, last_id = r["ts"], r["id"]
                yield row_to_event(r)

    def count_events(self, where: str = "1=1", params: Iterable[Any] = ()) -> int:
        row = self.query_one(f"SELECT COUNT(*) AS c FROM events WHERE {where}", params)
        return int(row["c"]) if row else 0

    # ---------- резервное копирование ----------
    def backup(self, dest_dir: str | None = None) -> str:
        dest_dir = dest_dir or os.path.join(os.path.dirname(self.path), "backup")
        os.makedirs(dest_dir, exist_ok=True)
        import time
        dest = os.path.join(dest_dir, f"{os.path.splitext(os.path.basename(self.path))[0]}_"
                                      f"{time.strftime('%Y%m%d_%H%M%S')}.db")
        with self._lock:
            target = sqlite3.connect(dest)
            self.conn.backup(target)
            target.close()
        return dest

    @staticmethod
    def restore(backup_path: str, db_path: str) -> None:
        shutil.copyfile(backup_path, db_path)


def row_to_event(r: sqlite3.Row) -> dict:
    return {
        "id": r["id"], "session_id": r["session_id"], "ts": r["ts"], "host": r["host"], "channel": r["channel"],
        "event_id": r["event_id"], "record_id": r["record_id"], "fields": json.loads(r["fields"] or "{}"),
        "norm": json.loads(r["norm"] or "{}"), "subjects": json.loads(r["subjects"] or "[]"),
        "scenario": r["scenario"], "split": r["split"],
    }
