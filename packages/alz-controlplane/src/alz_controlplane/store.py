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
    → executing → attesting → complete / failed. v1 of the API covers
    through executing and attesting.
    """

    SUBMITTED = "submitted"
    LEASED = "leased"
    AWAITING_APPROVAL = "awaiting_approval"
    APPROVED = "approved"
    EXECUTING = "executing"
    ATTESTING = "attesting"
    COMPLETE = "complete"
    FAILED = "failed"


@dataclass
class JobRecord:
    job_id: str
    state: JobState
    job_doc: dict[str, Any]
    plan_doc: dict[str, Any] | None
    execution_result: dict[str, Any] | None
    evidence_artifacts: list[dict[str, Any]]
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


class DuplicateApprover(JobStoreError):
    """An approver with this key_id has already signed this plan."""


class RunnerMismatch(JobStoreError):
    """The runner submitting results does not own this job's lease."""


class EvidenceNotRequired(JobStoreError):
    """Submitted artifact's evidence_id is not in the job's evidence_requirements."""


class DuplicateEvidence(JobStoreError):
    """An artifact for this evidence_id has already been recorded for the job."""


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

CREATE TABLE IF NOT EXISTS execution_results (
    job_id TEXT PRIMARY KEY REFERENCES jobs(job_id) ON DELETE CASCADE,
    result_doc TEXT NOT NULL,
    recorded_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence_artifacts (
    job_id TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
    evidence_id TEXT NOT NULL,
    artifact_doc TEXT NOT NULL,
    recorded_at REAL NOT NULL,
    PRIMARY KEY (job_id, evidence_id)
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
            execution_result=None,
            evidence_artifacts=[],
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
            execution_result=None,
            evidence_artifacts=[],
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

    def record_approval(
        self, job_id: str, approver_block: dict[str, Any]
    ) -> JobRecord:
        """Append an approver signature to a plan and mark the job APPROVED.

        ``approver_block`` is an already-verified ``ApproverSignature``
        dict (algorithm/key_id/value/approved_at). The caller is
        responsible for cryptographic verification before handing it here.

        For the MVP, one approval is sufficient to transition to APPROVED.
        Threshold logic (resolved from ``approval_policy.policy_name``) is
        a follow-up slice.
        """
        now = time.time()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            committed = False
            try:
                row = self._conn.execute(
                    "SELECT j.state, p.plan_doc FROM jobs j "
                    "LEFT JOIN plans p USING (job_id) WHERE j.job_id=?",
                    (job_id,),
                ).fetchone()
                if row is None:
                    raise JobNotFound(job_id)
                current_state = JobState(row[0])
                plan_json = row[1]
                if current_state != JobState.AWAITING_APPROVAL or plan_json is None:
                    raise InvalidStateTransition(
                        f"Job {job_id!r} is in state {current_state.value!r}; "
                        "approval requires state 'awaiting_approval'."
                    )
                plan_doc = json.loads(plan_json)
                approvers = plan_doc["signatures"]["approvers"]
                if any(a["key_id"] == approver_block["key_id"] for a in approvers):
                    raise DuplicateApprover(
                        f"Approver {approver_block['key_id']!r} has already "
                        f"signed plan for job {job_id!r}."
                    )
                approvers.append(approver_block)
                updated_plan_json = json.dumps(
                    plan_doc, separators=(",", ":"), sort_keys=True
                )
                self._conn.execute(
                    "UPDATE plans SET plan_doc=?, uploaded_at=? WHERE job_id=?",
                    (updated_plan_json, now, job_id),
                )
                self._conn.execute(
                    "UPDATE jobs SET state=?, updated_at=? WHERE job_id=?",
                    (JobState.APPROVED.value, now, job_id),
                )
                self._conn.execute("COMMIT")
                committed = True
            finally:
                if not committed:
                    self._conn.execute("ROLLBACK")
        rec = self.get(job_id)
        assert rec is not None
        return rec

    def lease_next_execute(self, runner_id: str) -> JobRecord | None:
        """Atomically claim the oldest APPROVED job for execution.

        Returns ``None`` if no approved job is available. Transitions the
        job to ``EXECUTING``. The runner that calls this need not be the
        same runner that performed interpretation (MVP simplification).
        """
        now = time.time()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            committed = False
            try:
                row = self._conn.execute(
                    "SELECT j.job_id, j.job_doc, j.created_at, p.plan_doc "
                    "FROM jobs j LEFT JOIN plans p USING (job_id) "
                    "WHERE j.state=? ORDER BY j.created_at ASC LIMIT 1",
                    (JobState.APPROVED.value,),
                ).fetchone()
                if row is None:
                    self._conn.execute("COMMIT")
                    committed = True
                    return None
                job_id, job_doc_json, created_at, plan_doc_json = row
                self._conn.execute(
                    "UPDATE jobs SET state=?, leased_by=?, updated_at=? WHERE job_id=?",
                    (JobState.EXECUTING.value, runner_id, now, job_id),
                )
                self._conn.execute("COMMIT")
                committed = True
            finally:
                if not committed:
                    self._conn.execute("ROLLBACK")
        return JobRecord(
            job_id=job_id,
            state=JobState.EXECUTING,
            job_doc=json.loads(job_doc_json),
            plan_doc=json.loads(plan_doc_json) if plan_doc_json else None,
            execution_result=None,
            evidence_artifacts=[],
            created_at=created_at,
            updated_at=now,
            leased_by=runner_id,
        )

    def record_execution(
        self, job_id: str, result_doc: dict[str, Any]
    ) -> JobRecord:
        """Persist an execution result and advance the job state.

        ``result_doc`` must contain ``runner_id`` matching the current
        ``leased_by`` and ``status`` of ``"success"`` or ``"failure"``.
        On success → ATTESTING; on failure → FAILED.
        """
        now = time.time()
        status = result_doc.get("status")
        if status not in ("success", "failure"):
            raise ValueError(
                f"execution result status must be 'success' or 'failure', got {status!r}."
            )
        runner_id = result_doc.get("runner_id", "")
        payload = json.dumps(result_doc, separators=(",", ":"), sort_keys=True)

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            committed = False
            try:
                row = self._conn.execute(
                    "SELECT state, leased_by FROM jobs WHERE job_id=?", (job_id,)
                ).fetchone()
                if row is None:
                    raise JobNotFound(job_id)
                current_state = JobState(row[0])
                leased_by = row[1]
                if current_state != JobState.EXECUTING:
                    raise InvalidStateTransition(
                        f"Job {job_id!r} is in state {current_state.value!r}; "
                        "execution result requires state 'executing'."
                    )
                if leased_by != runner_id:
                    raise RunnerMismatch(
                        f"Job {job_id!r} is leased by {leased_by!r}; "
                        f"runner {runner_id!r} cannot post results."
                    )
                next_state = (
                    JobState.ATTESTING if status == "success" else JobState.FAILED
                )
                self._conn.execute(
                    "INSERT OR REPLACE INTO execution_results"
                    "(job_id, result_doc, recorded_at) VALUES (?, ?, ?)",
                    (job_id, payload, now),
                )
                self._conn.execute(
                    "UPDATE jobs SET state=?, updated_at=? WHERE job_id=?",
                    (next_state.value, now, job_id),
                )
                self._conn.execute("COMMIT")
                committed = True
            finally:
                if not committed:
                    self._conn.execute("ROLLBACK")
        rec = self.get(job_id)
        assert rec is not None
        return rec

    # ------------------------------------------------------------------
    # Reads
    # ------------------------------------------------------------------

    def get(self, job_id: str) -> JobRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT j.job_id, j.state, j.job_doc, j.created_at, j.updated_at, "
                "j.leased_by, p.plan_doc, e.result_doc "
                "FROM jobs j "
                "LEFT JOIN plans p USING (job_id) "
                "LEFT JOIN execution_results e USING (job_id) "
                "WHERE j.job_id=?",
                (job_id,),
            ).fetchone()
            if row is None:
                return None
            artifact_rows = self._conn.execute(
                "SELECT artifact_doc FROM evidence_artifacts "
                "WHERE job_id=? ORDER BY recorded_at ASC",
                (job_id,),
            ).fetchall()
        (job_id, state, job_doc, created_at, updated_at, leased_by, plan_doc, result_doc) = row
        return JobRecord(
            job_id=job_id,
            state=JobState(state),
            job_doc=json.loads(job_doc),
            plan_doc=json.loads(plan_doc) if plan_doc else None,
            execution_result=json.loads(result_doc) if result_doc else None,
            evidence_artifacts=[json.loads(r[0]) for r in artifact_rows],
            created_at=created_at,
            updated_at=updated_at,
            leased_by=leased_by,
        )

    def append_evidence(
        self,
        job_id: str,
        artifact_doc: dict[str, Any],
        required_set: frozenset[str],
    ) -> JobRecord:
        """Record an evidence artifact for an ATTESTING job.

        - Rejects artifacts whose ``evidence_id`` is not in
          ``required_set`` (the job's ``evidence_requirements``).
        - Rejects duplicates for the same ``(job_id, evidence_id)``.
        - When the full required set has been satisfied, transitions the
          job to ``COMPLETE``.
        """
        now = time.time()
        evidence_id = artifact_doc["evidence_id"]
        if evidence_id not in required_set:
            raise EvidenceNotRequired(
                f"evidence_id={evidence_id!r} is not in the job's "
                "evidence_requirements."
            )
        payload = json.dumps(artifact_doc, separators=(",", ":"), sort_keys=True)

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
                if current_state != JobState.ATTESTING:
                    raise InvalidStateTransition(
                        f"Job {job_id!r} is in state {current_state.value!r}; "
                        "evidence upload requires state 'attesting'."
                    )
                try:
                    self._conn.execute(
                        "INSERT INTO evidence_artifacts"
                        "(job_id, evidence_id, artifact_doc, recorded_at) "
                        "VALUES (?, ?, ?, ?)",
                        (job_id, evidence_id, payload, now),
                    )
                except sqlite3.IntegrityError as exc:
                    raise DuplicateEvidence(
                        f"Evidence {evidence_id!r} already recorded for job "
                        f"{job_id!r}."
                    ) from exc
                # Check completion: is every required evidence_id recorded?
                collected_rows = self._conn.execute(
                    "SELECT evidence_id FROM evidence_artifacts WHERE job_id=?",
                    (job_id,),
                ).fetchall()
                collected = {r[0] for r in collected_rows}
                if collected >= required_set:
                    self._conn.execute(
                        "UPDATE jobs SET state=?, updated_at=? WHERE job_id=?",
                        (JobState.COMPLETE.value, now, job_id),
                    )
                else:
                    self._conn.execute(
                        "UPDATE jobs SET updated_at=? WHERE job_id=?",
                        (now, job_id),
                    )
                self._conn.execute("COMMIT")
                committed = True
            finally:
                if not committed:
                    self._conn.execute("ROLLBACK")
        rec = self.get(job_id)
        assert rec is not None
        return rec
