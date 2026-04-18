"""Evidence artifact — signed output of the attest stage (design doc §4.3).

A runner produces one :class:`EvidenceArtifact` per value in the owning
job's ``evidence_requirements``. Each artifact is signed by the runner
over its canonical JSON bytes (all fields except ``signature``).

This module owns only the artifact envelope. The per-``evidence_id``
payload schema lives in the standards pack (``pack.evidence.schema``);
that per-schema validation is the runner/control-plane's responsibility
to wire in separately — it is deliberately out of scope here.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from alz_schemas.job import Signature

UlidStr = Annotated[str, Field(pattern=r"^[0-9A-HJKMNP-TV-Z]{26}$")]


class EvidenceProducerKind(str, Enum):
    """Kinds of producer that may emit evidence."""

    RUNNER = "runner"


class EvidenceProducer(BaseModel):
    """Identity of the process that produced the artifact."""

    model_config = ConfigDict(extra="forbid")

    kind: EvidenceProducerKind
    id: str = Field(min_length=1)
    version: str | None = None


class EvidenceArtifact(BaseModel):
    """A single signed evidence artifact.

    The ``evidence_id`` field names the logical evidence requirement (e.g.
    ``iam_policy_hashes``) and must match one of the values in the
    owning job's ``evidence_requirements`` array. ``payload`` is opaque
    at this layer.
    """

    model_config = ConfigDict(extra="forbid")

    evidence_artifact_id: UlidStr
    evidence_schema_version: Literal["1.0.0"]
    evidence_id: Annotated[str, Field(pattern=r"^[a-z][a-z0-9_-]*[a-z0-9]$")]
    job_id: UlidStr
    plan_id: UlidStr
    produced_at: datetime
    produced_by: EvidenceProducer
    payload: dict[str, Any]
    signature: Signature
