"""FastAPI app factory for the control-plane.

Endpoints (v1 slice):

- ``POST /v1/jobs`` — accept a signed job document; validates signature,
  persists, returns ``{"job_id": ...}``.
- ``GET /v1/jobs/{job_id}`` — return the stored job, its state, and
  current plan (if any).
- ``GET /v1/jobs/next?runner_id=...`` — runner pull endpoint; leases the
  oldest SUBMITTED job to the given runner and returns it. ``204`` when
  the queue is empty.
- ``POST /v1/jobs/{job_id}/plan`` — runner uploads a signed plan
  document; validates and moves job to ``awaiting_approval``.
- ``POST /v1/jobs/{job_id}/approvals`` — approver submits a signature
  over the stored plan's canonical bytes; moves job to ``approved``.
- ``GET /v1/jobs/next?runner_id=...&stage=execute`` — runner pull for the
  execute stage; leases oldest APPROVED job, moves to ``executing``.
- ``POST /v1/jobs/{job_id}/execution`` — runner reports execution results;
  moves job to ``attesting`` (success) or ``failed`` (failure).

Document-level authenticity is enforced by ``alz_schemas`` signatures.
HTTP-level OIDC auth is a deliberate follow-up (design doc §7.1).
"""

from __future__ import annotations

import base64
import binascii
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse

from alz_schemas import (
    SchemaValidationError,
    SignatureValidationError,
    validate_evidence,
    validate_job,
    validate_plan,
)
from alz_schemas.signing import verify_plan_signature

from alz_controlplane.keys import KeyRegistry
from alz_controlplane.store import (
    DuplicateApprover,
    DuplicateEvidence,
    DuplicateJob,
    EvidenceNotRequired,
    InvalidStateTransition,
    JobNotFound,
    JobRecord,
    JobState,
    JobStore,
    RunnerMismatch,
)


@dataclass
class AppConfig:
    """Startup configuration."""

    db_path: Path
    keys: KeyRegistry = field(default_factory=KeyRegistry)


def _record_to_response(rec: JobRecord) -> dict[str, Any]:
    return {
        "job_id": rec.job_id,
        "state": rec.state.value,
        "leased_by": rec.leased_by,
        "created_at": rec.created_at,
        "updated_at": rec.updated_at,
        "job": rec.job_doc,
        "plan": rec.plan_doc,
        "execution_result": rec.execution_result,
        "evidence_artifacts": rec.evidence_artifacts,
    }


def create_app(config: AppConfig) -> FastAPI:
    """Build a FastAPI app bound to the given config.

    The app stores the :class:`JobStore` and :class:`KeyRegistry` on
    ``app.state`` so tests can swap them per fixture.
    """
    store = JobStore(config.db_path)

    @asynccontextmanager
    async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            store.close()

    app = FastAPI(title="alz-controlplane", version="0.1.0", lifespan=_lifespan)
    app.state.store = store
    app.state.keys = config.keys

    # --- helpers --------------------------------------------------------

    def _store() -> JobStore:
        return app.state.store  # type: ignore[no-any-return]

    def _keys() -> KeyRegistry:
        return app.state.keys  # type: ignore[no-any-return]

    # --- routes ---------------------------------------------------------

    @app.post("/v1/jobs", status_code=status.HTTP_201_CREATED)
    async def submit_job(request: Request) -> JSONResponse:
        try:
            body = await request.json()
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Request body is not valid JSON: {exc}",
            ) from exc
        if not isinstance(body, dict):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Request body must be a JSON object.",
            )

        try:
            job = validate_job(body, _keys())
        except SchemaValidationError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=str(exc),
            ) from exc
        except SignatureValidationError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)
            ) from exc

        try:
            rec = _store().submit(job.job_id, body)
        except DuplicateJob as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT, detail=str(exc)
            ) from exc
        return JSONResponse(
            status_code=status.HTTP_201_CREATED,
            content={"job_id": rec.job_id, "state": rec.state.value},
        )

    @app.get("/v1/jobs/next")
    async def lease_next(runner_id: str, stage: str = "interpret") -> Response:
        if not runner_id.strip():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="runner_id must be non-empty.",
            )
        if stage not in ("interpret", "execute"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="stage must be 'interpret' or 'execute'.",
            )
        if stage == "execute":
            rec = _store().lease_next_execute(runner_id)
        else:
            rec = _store().lease_next(runner_id)
        if rec is None:
            return Response(status_code=status.HTTP_204_NO_CONTENT)
        return JSONResponse(content=_record_to_response(rec))

    @app.get("/v1/jobs/{job_id}")
    async def get_job(job_id: str) -> JSONResponse:
        rec = _store().get(job_id)
        if rec is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail=f"Job {job_id!r} not found."
            )
        return JSONResponse(content=_record_to_response(rec))

    @app.post("/v1/jobs/{job_id}/plan", status_code=status.HTTP_202_ACCEPTED)
    async def upload_plan(job_id: str, request: Request) -> JSONResponse:
        try:
            body = await request.json()
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Request body is not valid JSON: {exc}",
            ) from exc
        if not isinstance(body, dict):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Request body must be a JSON object.",
            )

        try:
            plan = validate_plan(body, _keys())
        except SchemaValidationError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=str(exc),
            ) from exc
        except SignatureValidationError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)
            ) from exc

        # Lineage must match the URL.
        if plan.lineage.job_id != job_id:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=(
                    f"Plan lineage.job_id={plan.lineage.job_id!r} does not match "
                    f"URL job_id={job_id!r}."
                ),
            )

        try:
            rec = _store().attach_plan(job_id, body)
        except JobNotFound as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail=f"Job {job_id!r} not found."
            ) from exc
        except InvalidStateTransition as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT, detail=str(exc)
            ) from exc
        # Drop the full job/plan payload on hot path; return just the state.
        return JSONResponse(
            status_code=status.HTTP_202_ACCEPTED,
            content={"job_id": rec.job_id, "state": rec.state.value},
        )

    @app.post(
        "/v1/jobs/{job_id}/approvals", status_code=status.HTTP_202_ACCEPTED
    )
    async def submit_approval(job_id: str, request: Request) -> JSONResponse:
        try:
            body = await request.json()
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Request body is not valid JSON: {exc}",
            ) from exc
        if not isinstance(body, dict):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Request body must be a JSON object.",
            )

        required = {"algorithm", "key_id", "value", "approved_at"}
        missing = required - body.keys()
        if missing:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Approver signature missing required fields: "
                f"{sorted(missing)}.",
            )
        extra = body.keys() - required
        if extra:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Approver signature has unexpected fields: {sorted(extra)}.",
            )
        if body["algorithm"] != "ed25519":
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Unsupported signature algorithm: {body['algorithm']!r}.",
            )

        rec = _store().get(job_id)
        if rec is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Job {job_id!r} not found.",
            )
        if rec.state != JobState.AWAITING_APPROVAL or rec.plan_doc is None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    f"Job {job_id!r} is in state {rec.state.value!r}; "
                    "approval requires state 'awaiting_approval'."
                ),
            )

        try:
            public_key = _keys()(body["key_id"])
        except KeyError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Unknown key_id: {body['key_id']!r}.",
            ) from exc

        try:
            sig_bytes = base64.b64decode(body["value"], validate=True)
        except (binascii.Error, ValueError) as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Approver signature value is not valid base64: {exc}.",
            ) from exc

        if not verify_plan_signature(rec.plan_doc, sig_bytes, public_key):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Approver signature does not verify against the stored plan.",
            )

        try:
            rec = _store().record_approval(job_id, body)
        except JobNotFound as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Job {job_id!r} not found.",
            ) from exc
        except InvalidStateTransition as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT, detail=str(exc)
            ) from exc
        except DuplicateApprover as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT, detail=str(exc)
            ) from exc

        approvers = rec.plan_doc["signatures"]["approvers"] if rec.plan_doc else []
        return JSONResponse(
            status_code=status.HTTP_202_ACCEPTED,
            content={
                "job_id": rec.job_id,
                "state": rec.state.value,
                "approvers_count": len(approvers),
            },
        )

    @app.post(
        "/v1/jobs/{job_id}/execution", status_code=status.HTTP_202_ACCEPTED
    )
    async def upload_execution_result(job_id: str, request: Request) -> JSONResponse:
        try:
            body = await request.json()
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Request body is not valid JSON: {exc}",
            ) from exc
        if not isinstance(body, dict):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Request body must be a JSON object.",
            )

        required = {"status", "runner_id", "completed_at", "operation_results"}
        missing = required - body.keys()
        if missing:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Execution result missing required fields: {sorted(missing)}.",
            )
        if body["status"] not in ("success", "failure"):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="status must be 'success' or 'failure'.",
            )
        if not isinstance(body["operation_results"], list):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="operation_results must be an array.",
            )

        try:
            rec = _store().record_execution(job_id, body)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
            ) from exc
        except JobNotFound as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Job {job_id!r} not found.",
            ) from exc
        except InvalidStateTransition as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT, detail=str(exc)
            ) from exc
        except RunnerMismatch as exc:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)
            ) from exc

        return JSONResponse(
            status_code=status.HTTP_202_ACCEPTED,
            content={"job_id": rec.job_id, "state": rec.state.value},
        )

    @app.post(
        "/v1/jobs/{job_id}/evidence", status_code=status.HTTP_202_ACCEPTED
    )
    async def upload_evidence(job_id: str, request: Request) -> JSONResponse:
        try:
            body = await request.json()
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Request body is not valid JSON: {exc}",
            ) from exc
        if not isinstance(body, dict):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Request body must be a JSON object.",
            )

        try:
            artifact = validate_evidence(body, _keys())
        except SchemaValidationError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=str(exc),
            ) from exc
        except SignatureValidationError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)
            ) from exc

        # Lineage must match the URL.
        if artifact.job_id != job_id:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=(
                    f"Evidence job_id={artifact.job_id!r} does not match "
                    f"URL job_id={job_id!r}."
                ),
            )

        rec = _store().get(job_id)
        if rec is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Job {job_id!r} not found.",
            )
        required_set = frozenset(rec.job_doc.get("evidence_requirements", []))

        # Must be ATTESTING before we check runner ownership; a SUBMITTED
        # job has no leased_by yet, and the state conflict is the more
        # informative error.
        if rec.state != JobState.ATTESTING:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    f"Job {job_id!r} is in state {rec.state.value!r}; "
                    "evidence upload requires state 'attesting'."
                ),
            )

        # Evidence plan_id should point at the plan we're attesting.
        if rec.plan_doc is not None and artifact.plan_id != rec.plan_doc["plan_id"]:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=(
                    f"Evidence plan_id={artifact.plan_id!r} does not match "
                    f"the job's plan_id={rec.plan_doc['plan_id']!r}."
                ),
            )

        # Runner attestation requires the job to still be leased to this runner.
        if rec.leased_by != artifact.produced_by.id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Job {job_id!r} is leased by {rec.leased_by!r}; "
                    f"runner {artifact.produced_by.id!r} cannot attest."
                ),
            )

        try:
            rec = _store().append_evidence(job_id, body, required_set)
        except JobNotFound as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Job {job_id!r} not found.",
            ) from exc
        except InvalidStateTransition as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT, detail=str(exc)
            ) from exc
        except EvidenceNotRequired as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
            ) from exc
        except DuplicateEvidence as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT, detail=str(exc)
            ) from exc

        collected = {a["evidence_id"] for a in rec.evidence_artifacts}
        outstanding = sorted(required_set - collected)
        return JSONResponse(
            status_code=status.HTTP_202_ACCEPTED,
            content={
                "job_id": rec.job_id,
                "state": rec.state.value,
                "collected": sorted(collected),
                "outstanding": outstanding,
            },
        )

    # Silence the unused-in-closure warning; also pins the state type.
    _ = JobState

    return app
