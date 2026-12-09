"""The evidence ledger.

A red-team run that reports findings without the traffic that proves them is not reproducible, and an
automated run makes enough noise that "the agent said so" is worthless. The ledger records, in order: the run
manifest at start and end, every HTTP exchange the scope gate saw (allowed or blocked), every attacker claim and
every verifier verdict. Every row carries the run id; every exchange carries the attempt id and phase
(probe, attacker, verifier) that made it; every claim lists the ids of its exchanges. So a finding in the report
points back to the exact requests that established it, even when several runs share one ledger file.

The log is JSONL so it diffs and greps; a SQLite mirror makes counts and queries cheap. SQLite triggers reject
UPDATE and DELETE on the ledger tables, so rows cannot be edited or removed through SQLite by accident. That is
append-only by convention plus a guard rail, not a tamper-proof store: whoever holds the file can drop the
triggers. Ship the JSONL somewhere write-once if you need that.
"""

from __future__ import annotations

import json
import sqlite3
import time
import uuid
from dataclasses import asdict
from pathlib import Path
from typing import Any

from .model import Claim, Exchange

_TABLES = ("exchanges", "events")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS exchanges(
    id INTEGER PRIMARY KEY, run_id TEXT, attempt_id TEXT, phase TEXT, ts REAL, method TEXT, url TEXT,
    allowed INTEGER, status_code INTEGER, reason TEXT, request_summary TEXT, response_summary TEXT);
CREATE TABLE IF NOT EXISTS events(
    id INTEGER PRIMARY KEY, run_id TEXT, ts REAL, kind TEXT, attempt_id TEXT, body TEXT);
"""

_COLUMNS = {"exchanges": ("run_id", "attempt_id", "phase"), "events": ("run_id",)}


class Ledger:
    def __init__(self, path: str | Path | None = None) -> None:
        # :memory: for tests and dry runs; a file for a real engagement you want to keep.
        self._db = sqlite3.connect(":memory:" if path is None else str(path))
        self._db.row_factory = sqlite3.Row
        self._db.executescript(_SCHEMA)
        self._upgrade()
        for t in _TABLES:
            for op in ("UPDATE", "DELETE"):
                self._db.execute(
                    f"CREATE TRIGGER IF NOT EXISTS {t}_no_{op.lower()} BEFORE {op} ON {t} "
                    f"BEGIN SELECT RAISE(ABORT, 'ledger is append-only'); END")
        self._db.commit()
        self._jsonl = None if path is None else open(Path(path).with_suffix(".jsonl"), "a", encoding="utf-8")
        self.run_id = ""

    def _upgrade(self) -> None:
        # A ledger file written by an older version lacks the id columns; add them so old and new runs coexist.
        for table, cols in _COLUMNS.items():
            have = {r["name"] for r in self._db.execute(f"PRAGMA table_info({table})")}
            for c in cols:
                if c not in have:
                    self._db.execute(f"ALTER TABLE {table} ADD COLUMN {c} TEXT")

    def _emit(self, kind: str, payload: dict[str, Any]) -> None:
        if self._jsonl is not None:
            self._jsonl.write(json.dumps({"kind": kind, "run_id": self.run_id, **payload}, default=str) + "\n")
            self._jsonl.flush()

    # --- runs ------------------------------------------------------------
    def start_run(self, manifest: dict[str, Any]) -> str:
        """Open a run: mint its id and record the manifest as it stands before any request is sent."""
        self.run_id = uuid.uuid4().hex
        self.record_event("run_start", "", manifest | {"run_id": self.run_id})
        return self.run_id

    def end_run(self, manifest: dict[str, Any]) -> None:
        self.record_event("run_end", "", manifest | {"run_id": self.run_id})

    # --- writes ----------------------------------------------------------
    def record_exchange(self, ex: Exchange) -> int:
        cur = self._db.execute(
            "INSERT INTO exchanges(run_id,attempt_id,phase,ts,method,url,allowed,status_code,reason,"
            "request_summary,response_summary) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (self.run_id, ex.attempt_id, ex.phase, ex.ts, ex.method, ex.url, int(ex.allowed), ex.status_code,
             ex.reason, ex.request_summary, ex.response_summary),
        )
        self._db.commit()
        row_id = int(cur.lastrowid)
        self._emit("exchange", asdict(ex) | {"id": row_id})
        return row_id

    def record_event(self, kind: str, attempt_id: str, body: dict[str, Any]) -> None:
        self._db.execute("INSERT INTO events(run_id,ts,kind,attempt_id,body) VALUES(?,?,?,?,?)",
                         (self.run_id, time.time(), kind, attempt_id, json.dumps(body, default=str)))
        self._db.commit()
        self._emit(kind, {"attempt_id": attempt_id, **body})

    def record_claim(self, kind: str, attempt_id: str, claim: Claim) -> None:
        self.record_event(kind, attempt_id, {
            "won": claim.won, "detail": claim.detail, "evidence": claim.evidence, "blocked": claim.blocked,
            "exchange_ids": [e.id for e in claim.exchanges]})

    # --- queries (scoped to the current run) ----------------------------
    def blocked_count(self) -> int:
        return self._db.execute("SELECT COUNT(*) c FROM exchanges WHERE allowed=0 AND run_id=?",
                                (self.run_id,)).fetchone()["c"]

    def exchange_count(self) -> int:
        return self._db.execute("SELECT COUNT(*) c FROM exchanges WHERE run_id=?",
                                (self.run_id,)).fetchone()["c"]

    def blocked(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self._db.execute(
            "SELECT id,attempt_id,phase,method,url,reason FROM exchanges WHERE allowed=0 AND run_id=? ORDER BY id",
            (self.run_id,)).fetchall()]

    def close(self) -> None:
        if self._jsonl is not None:
            self._jsonl.close()
        self._db.close()
