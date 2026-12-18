"""Durable state in one SQLite file: the task queue, the items, and every fetch outcome.

This is the stand-in for Kafka + a sink. The queue gives the same guarantees the job ad asks
for (files, reprise, déduplication):
- a task is unique per (source, url), so a URL is never queued twice;
- a worker *leases* a task; if the process dies, the lease expires and the task is retried
  (at-least-once delivery, resume after crash);
- an item is unique per (source, key); a re-seen item is counted as a duplicate, or as
  "changed" when its content hash differs.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from dataclasses import dataclass

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
CREATE TABLE IF NOT EXISTS tasks (
  id INTEGER PRIMARY KEY,
  source TEXT NOT NULL,
  url TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT 'page',
  state TEXT NOT NULL DEFAULT 'pending',   -- pending | leased | done | dead
  attempts INTEGER NOT NULL DEFAULT 0,
  next_at REAL NOT NULL DEFAULT 0,
  lease_until REAL NOT NULL DEFAULT 0,
  last_outcome TEXT,
  UNIQUE(source, url)
);
CREATE INDEX IF NOT EXISTS tasks_ready ON tasks(state, next_at);
CREATE TABLE IF NOT EXISTS items (
  source TEXT NOT NULL,
  key TEXT NOT NULL,
  content_hash TEXT NOT NULL,
  data TEXT NOT NULL,
  first_seen REAL NOT NULL,
  last_seen REAL NOT NULL,
  versions INTEGER NOT NULL DEFAULT 1,
  PRIMARY KEY(source, key)
);
CREATE TABLE IF NOT EXISTS fetches (
  ts REAL NOT NULL,
  source TEXT NOT NULL,
  url TEXT NOT NULL,
  route TEXT NOT NULL,          -- api | http | browser
  outcome TEXT NOT NULL,
  status INTEGER,
  ms REAL,
  n_items INTEGER NOT NULL DEFAULT 0,
  n_new INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS fetches_src ON fetches(source, ts);
CREATE TABLE IF NOT EXISTS quarantine (
  ts REAL NOT NULL,
  source TEXT NOT NULL,
  url TEXT NOT NULL,
  stage TEXT NOT NULL,          -- link | dns | redirect | content
  verdict TEXT NOT NULL,        -- block | quarantine
  score INTEGER NOT NULL,
  reasons TEXT NOT NULL,
  sha256 TEXT,                  -- of the fetched body (content stage); the body itself is not kept
  sightings INTEGER NOT NULL DEFAULT 1,
  UNIQUE(source, url, stage)
);
CREATE TABLE IF NOT EXISTS alerts (
  ts REAL NOT NULL,
  source TEXT NOT NULL,
  level TEXT NOT NULL,
  message TEXT NOT NULL
);
"""


@dataclass
class Task:
    id: int
    source: str
    url: str
    kind: str
    attempts: int


def content_hash(data: dict) -> str:
    return hashlib.sha256(json.dumps(data, sort_keys=True, ensure_ascii=False).encode()).hexdigest()[:16]


class Store:
    def __init__(self, path: str):
        self.db = sqlite3.connect(path, isolation_level=None)
        self.db.executescript(SCHEMA)

    # ---- queue -------------------------------------------------------------------------
    def enqueue(self, source: str, urls, kind: str = "page") -> int:
        cur = self.db.executemany(
            "INSERT OR IGNORE INTO tasks(source, url, kind) VALUES (?, ?, ?)",
            [(source, u, kind) for u in urls],
        )
        return cur.rowcount

    def recover_expired_leases(self, now: float | None = None) -> int:
        """Crash recovery: a lease that ran out means its worker died. Put the task back."""
        now = time.time() if now is None else now
        return self.db.execute(
            "UPDATE tasks SET state='pending' WHERE state='leased' AND lease_until < ?", (now,)
        ).rowcount

    def claim(self, sources: list[str], limit: int, lease_s: float = 60.0) -> list[Task]:
        if not sources:
            return []
        now = time.time()
        marks = ",".join("?" * len(sources))
        rows = self.db.execute(
            f"""UPDATE tasks SET state='leased', lease_until=?, attempts=attempts+1
                WHERE id IN (SELECT id FROM tasks WHERE state='pending' AND next_at<=?
                             AND source IN ({marks}) ORDER BY next_at, id LIMIT ?)
                RETURNING id, source, url, kind, attempts""",
            (now + lease_s, now, *sources, limit),
        ).fetchall()
        return [Task(*r) for r in rows]

    def complete(self, task_id: int, outcome: str) -> None:
        self.db.execute("UPDATE tasks SET state='done', last_outcome=? WHERE id=?", (outcome, task_id))

    def retry(self, task_id: int, delay_s: float, outcome: str, max_attempts: int) -> bool:
        """Schedule a retry; returns False (and dead-letters the task) once attempts run out."""
        row = self.db.execute("SELECT attempts FROM tasks WHERE id=?", (task_id,)).fetchone()
        if row and row[0] >= max_attempts:
            self.db.execute("UPDATE tasks SET state='dead', last_outcome=? WHERE id=?", (outcome, task_id))
            return False
        self.db.execute(
            "UPDATE tasks SET state='pending', next_at=?, last_outcome=? WHERE id=?",
            (time.time() + delay_s, outcome, task_id),
        )
        return True

    def release(self, task_id: int, delay_s: float) -> None:
        """Hand a task back without spending an attempt (its source is paused)."""
        self.db.execute(
            "UPDATE tasks SET state='pending', attempts=MAX(attempts-1,0), next_at=? WHERE id=?",
            (time.time() + delay_s, task_id),
        )

    def pending_count(self, sources: list[str] | None = None) -> int:
        q = "SELECT COUNT(*) FROM tasks WHERE state IN ('pending','leased')"
        if sources:
            q += f" AND source IN ({','.join('?' * len(sources))})"
            return self.db.execute(q, sources).fetchone()[0]
        return self.db.execute(q).fetchone()[0]

    def next_ready_in(self) -> float | None:
        row = self.db.execute("SELECT MIN(next_at) FROM tasks WHERE state='pending'").fetchone()
        return None if row[0] is None else max(0.0, row[0] - time.time())

    # ---- items -------------------------------------------------------------------------
    def upsert_items(self, source: str, items: list[tuple[str, dict]]) -> tuple[int, int, int]:
        """Returns (new, changed, duplicate)."""
        now = time.time()
        new = changed = dup = 0
        self.db.execute("BEGIN")
        try:
            for key, data in items:
                h = content_hash(data)
                row = self.db.execute(
                    "SELECT content_hash FROM items WHERE source=? AND key=?", (source, key)
                ).fetchone()
                if row is None:
                    self.db.execute(
                        "INSERT INTO items VALUES (?,?,?,?,?,?,1)",
                        (source, key, h, json.dumps(data, ensure_ascii=False), now, now),
                    )
                    new += 1
                elif row[0] != h:
                    self.db.execute(
                        "UPDATE items SET content_hash=?, data=?, last_seen=?, versions=versions+1 "
                        "WHERE source=? AND key=?",
                        (h, json.dumps(data, ensure_ascii=False), now, source, key),
                    )
                    changed += 1
                else:
                    self.db.execute("UPDATE items SET last_seen=? WHERE source=? AND key=?", (now, source, key))
                    dup += 1
            self.db.execute("COMMIT")
        except Exception:
            self.db.execute("ROLLBACK")
            raise
        return new, changed, dup

    # ---- metrics + alerts --------------------------------------------------------------
    def log_fetch(self, source, url, route, outcome, status, ms, n_items=0, n_new=0) -> None:
        self.db.execute(
            "INSERT INTO fetches VALUES (?,?,?,?,?,?,?,?,?)",
            (time.time(), source, url, route, outcome, status, ms, n_items, n_new),
        )

    def quarantine(self, source, url, stage, verdict, score, reasons, sha256=None) -> bool:
        """Record a refused link/page; returns True the first time this one is seen."""
        cur = self.db.execute(
            "INSERT INTO quarantine VALUES (?,?,?,?,?,?,?,?,1) ON CONFLICT(source,url,stage) "
            "DO UPDATE SET sightings=sightings+1",
            (time.time(), source, url, stage, verdict, score, "; ".join(reasons), sha256))
        return self.db.execute("SELECT sightings FROM quarantine WHERE source=? AND url=? AND stage=?",
                               (source, url, stage)).fetchone()[0] == 1

    def alert(self, source: str, level: str, message: str) -> None:
        self.db.execute("INSERT INTO alerts VALUES (?,?,?,?)", (time.time(), source, level, message))
