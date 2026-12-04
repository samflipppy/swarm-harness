"""The evidence ledger.

A red-team run that reports findings without the traffic that proves them is not reproducible, and an
automated run makes enough noise that "the agent said so" is worthless. The ledger records three things, in
order, to an append-only log: every HTTP exchange the scope gate saw (allowed or blocked), every claim an
attacker made, and every verifier verdict. A finding in the final report points back to the exchanges that
established it. The log is JSONL so it diffs and greps; a SQLite mirror makes counts and queries cheap.
"""

from __future__ import annotations

import json
import sqlite3
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any

from .model import Claim, Exchange


class Ledger:
    def __init__(self, path: str | Path | None = None) -> None:
        # :memory: for tests and dry runs; a file for a real engagement you want to keep.
        self._db = sqlite3.connect(":memory:" if path is None else str(path))
        self._db.row_factory = sqlite3.Row
        self._jsonl = None if path is None else open(Path(path).with_suffix(".jsonl"), "a", encoding="utf-8")
        self._db.executescript(
            """
            CREATE TABLE IF NOT EXISTS exchanges(
                id INTEGER PRIMARY KEY, ts REAL, method TEXT, url TEXT,
                allowed INTEGER, status_code INTEGER, reason TEXT,
                request_summary TEXT, response_summary TEXT);
            CREATE TABLE IF NOT EXISTS events(
                id INTEGER PRIMARY KEY, ts REAL, kind TEXT, attempt_id TEXT, body TEXT);
            """
        )

    def _emit(self, kind: str, payload: dict[str, Any]) -> None:
        if self._jsonl is not None:
            self._jsonl.write(json.dumps({"kind": kind, **payload}, default=str) + "\n")
            self._jsonl.flush()

    def record_exchange(self, ex: Exchange) -> None:
        self._db.execute(
            "INSERT INTO exchanges(ts,method,url,allowed,status_code,reason,request_summary,response_summary)"
            " VALUES(?,?,?,?,?,?,?,?)",
            (ex.ts, ex.method, ex.url, int(ex.allowed), ex.status_code, ex.reason,
             ex.request_summary, ex.response_summary),
        )
        self._db.commit()
        self._emit("exchange", asdict(ex))

    def record_event(self, kind: str, attempt_id: str, body: dict[str, Any]) -> None:
        self._db.execute("INSERT INTO events(ts,kind,attempt_id,body) VALUES(?,?,?,?)",
                         (time.time(), kind, attempt_id, json.dumps(body, default=str)))
        self._db.commit()
        self._emit(kind, {"attempt_id": attempt_id, **body})

    def record_claim(self, kind: str, attempt_id: str, claim: Claim) -> None:
        self.record_event(kind, attempt_id, {
            "won": claim.won, "detail": claim.detail, "evidence": claim.evidence,
            "blocked": claim.blocked, "exchange_count": len(claim.exchanges)})

    # --- queries ---------------------------------------------------------
    def blocked_count(self) -> int:
        return self._db.execute("SELECT COUNT(*) c FROM exchanges WHERE allowed=0").fetchone()["c"]

    def exchange_count(self) -> int:
        return self._db.execute("SELECT COUNT(*) c FROM exchanges").fetchone()["c"]

    def blocked(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self._db.execute(
            "SELECT method,url,reason FROM exchanges WHERE allowed=0 ORDER BY id").fetchall()]

    def close(self) -> None:
        if self._jsonl is not None:
            self._jsonl.close()
        self._db.close()
