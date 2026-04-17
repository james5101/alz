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

Document-level authenticity is enforced by ``alz_schemas`` signatures.
HTTP-level OIDC auth is a deliberate follow-up (design doc §7.1).
"""

from __future__ import annotations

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
    validate_job,
    validate_plan,
)

from alz_controlplane.keys import KeyRegistry
from alz_controlplane.store import (
    DuplicateJob,
    InvalidStateTransition,
    JobNotFound,
    JobRecord,
    JobState,
    JobStore,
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
    async def lease_next(runner_id: str) -> Response:
        if not runner_id.strip():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="runner_id must be non-empty.",
            )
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

    # Silence the unused-in-closure warning; also pins the state type.
    _ = JobState

    return app
