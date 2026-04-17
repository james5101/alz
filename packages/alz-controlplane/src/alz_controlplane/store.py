"""SQLite-backed job store.

Minimal schema (two tables):

- ``jobs`` — one row per submitted job, with state + the signed document.
- ``plans`` — one row per job's current plan (latest upload wins).

Stored documents are the **canonical dicts as submitted** (including the
signature block). They are opaque to the store beyond ``job_id`` for
indexing. The store is synchronous — FastAPI handles blocking routes in
a thread pool.
"""

from __future__ import annotations

import enum
import json
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class JobState(str, enum.Enum):
    """Job lifecycle states for this slice.

    Full lifecycle (§4.3): submitted → leased → awaiting_approval → approved
    → executing → attesting → complete / failed. v1 of the API covers only
    the first three transitions.
    """

    SUBMITTED = "submitted"
    LEASED = "leased"
    AWAITING_APPROVAL = "awaiting_approval"


@dataclass
class JobRecord:
    job_id: str
    state: JobState
    job_doc: dict[str, Any]
    plan_doc: dict[str, Any] | None
    created_at: float
    updated_at: float
    leased_by: str | None


class JobStoreError(Exception):
    """Base class for store failures."""


class JobNotFound(JobStoreError):
    """Requested job_id does not exist."""


class DuplicateJob(JobStoreError):
    """A job with this job_id is already present."""


class InvalidStateTransition(JobStoreError):
    """Job is not in the state required for this operation."""


_SCHEMA = """
CREATE TABLE IF NOT EXISTS jobs (
    job_id TEXT PRIMARY KEY,
    state TEXT NOT NULL,
    job_doc TEXT NOT NULL,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    leased_by TEXT
);

CREATE TABLE IF NOT EXISTS plans (
    job_id TEXT PRIMARY KEY REFERENCES jobs(job_id) ON DELETE CASCADE,
    plan_doc TEXT NOT NULL,
    uploaded_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS jobs_state_created_idx
    ON jobs(state, created_at);
"""


class JobStore:
    """Thread-safe SQLite job store.

    Uses a single connection guarded by a lock. This is sufficient for an
    MVP control plane running behind a single process; later we can move
    to per-request connections + WAL mode if concurrency matters.
    """

    def __init__(self, db_path: str | Path) -> None:
        self._db_path = str(db_path)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(
            self._db_path,
            check_same_thread=False,
            isolation_level=None,  # autocommit; we manage transactions explicitly.
        )
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA foreign_keys=ON;")
        self._conn.executescript(_SCHEMA)

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ------------------------------------------------------------------
    # Writes
    # ------------------------------------------------------------------

    def submit(self, job_id: str, job_doc: dict[str, Any]) -> JobRecord:
        """Insert a new job in ``SUBMITTED`` state."""
        now = time.time()
        payload = json.dumps(job_doc, separators=(",", ":"), sort_keys=True)
        with self._lock:
            try:
                self._conn.execute(
                    "INSERT INTO jobs(job_id, state, job_doc, created_at, updated_at, "
                    "leased_by) VALUES (?, ?, ?, ?, ?, NULL)",
                    (job_id, JobState.SUBMITTED.value, payload, now, now),
                )
            except sqlite3.IntegrityError as exc:
                raise DuplicateJob(f"Job {job_id!r} already exists.") from exc
        return JobRecord(
            job_id=job_id,
            state=JobState.SUBMITTED,
            job_doc=job_doc,
            plan_doc=None,
            created_at=now,
            updated_at=now,
            leased_by=None,
        )

    def lease_next(self, runner_id: str) -> JobRecord | None:
        """Atomically claim the oldest SUBMITTED job for a runner.

        Returns ``None`` if no job is available. Transitions the job to
        ``LEASED``.
        """
        now = time.time()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            committed = False
            try:
                row = self._conn.execute(
                    "SELECT job_id, job_doc, created_at FROM jobs "
                    "WHERE state=? ORDER BY created_at ASC LIMIT 1",
                    (JobState.SUBMITTED.value,),
                ).fetchone()
                if row is None:
                    self._conn.execute("COMMIT")
                    committed = True
                    return None
                job_id, job_doc_json, created_at = row
                self._conn.execute(
                    "UPDATE jobs SET state=?, leased_by=?, updated_at=? WHERE job_id=?",
                    (JobState.LEASED.value, runner_id, now, job_id),
                )
                self._conn.execute("COMMIT")
                committed = True
            finally:
                if not committed:
                    self._conn.execute("ROLLBACK")
        return JobRecord(
            job_id=job_id,
            state=JobState.LEASED,
            job_doc=json.loads(job_doc_json),
            plan_doc=None,
            created_at=created_at,
            updated_at=now,
            leased_by=runner_id,
        )

    def attach_plan(self, job_id: str, plan_doc: dict[str, Any]) -> JobRecord:
        """Record a plan for a LEASED job and move it to AWAITING_APPROVAL."""
        now = time.time()
        payload = json.dumps(plan_doc, separators=(",", ":"), sort_keys=True)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            committed = False
            try:
                row = self._conn.execute(
                    "SELECT state FROM jobs WHERE job_id=?", (job_id,)
                ).fetchone()
                if row is None:
                    raise JobNotFound(job_id)
                current_state = JobState(row[0])
                if current_state != JobState.LEASED:
                    raise InvalidStateTransition(
                        f"Job {job_id!r} is in state {current_state.value!r}; "
                        "plan upload requires state 'leased'."
                    )
                self._conn.execute(
                    "INSERT OR REPLACE INTO plans(job_id, plan_doc, uploaded_at) "
                    "VALUES (?, ?, ?)",
                    (job_id, payload, now),
                )
                self._conn.execute(
                    "UPDATE jobs SET state=?, updated_at=? WHERE job_id=?",
                    (JobState.AWAITING_APPROVAL.value, now, job_id),
                )
                self._conn.execute("COMMIT")
                committed = True
            finally:
                if not committed:
                    self._conn.execute("ROLLBACK")
        rec = self.get(job_id)
        assert rec is not None  # just wrote it
        return rec

    # ------------------------------------------------------------------
    # Reads
    # ------------------------------------------------------------------

    def get(self, job_id: str) -> JobRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT j.job_id, j.state, j.job_doc, j.created_at, j.updated_at, "
                "j.leased_by, p.plan_doc "
                "FROM jobs j LEFT JOIN plans p USING (job_id) WHERE j.job_id=?",
                (job_id,),
            ).fetchone()
        if row is None:
            return None
        (job_id, state, job_doc, created_at, updated_at, leased_by, plan_doc) = row
        return JobRecord(
            job_id=job_id,
            state=JobState(state),
            job_doc=json.loads(job_doc),
            plan_doc=json.loads(plan_doc) if plan_doc else None,
            created_at=created_at,
            updated_at=updated_at,
            leased_by=leased_by,
        )
