"""Pydantic models mirroring the normative Job JSON Schema.

The JSON Schema files in ``alz_schemas.schemas`` are authoritative; these
models provide typed programmatic access after validation. If the two
diverge, the JSON Schema wins — tests enforce consistency.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class IntentType(str, Enum):
    """Closed enum of v1 intent types (design doc §5.4)."""

    BOOTSTRAP_WORKLOAD = "bootstrap_workload"
    DECOMMISSION_WORKLOAD = "decommission_workload"
    ROTATE_STANDARDS_PACK = "rotate_standards_pack"
    APPLY_DRIFT_REMEDIATION = "apply_drift_remediation"
    PROVISION_STATE_BACKEND = "provision_state_backend"


class SubmitterKind(str, Enum):
    USER = "user"
    SERVICE_ACCOUNT = "service_account"


class Submitter(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: SubmitterKind
    id: str = Field(min_length=1)
    auth_method: Literal["oidc"]
    auth_issuer: str | None = None


class PackRef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    version: Annotated[str, Field(pattern=r"^\d+\.\d+\.\d+$")]


class ApprovalPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    policy_name: str = Field(min_length=1)


class Signature(BaseModel):
    model_config = ConfigDict(extra="forbid")

    algorithm: Literal["ed25519"]
    key_id: str = Field(min_length=1)
    value: str = Field(min_length=1, description="Base64-encoded signature bytes.")


class Environment(str, Enum):
    DEV = "dev"
    STAGING = "staging"
    PROD = "prod"
    SANDBOX = "sandbox"


class CloudProvider(str, Enum):
    AWS = "aws"


class DataClassification(str, Enum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"


class BootstrapWorkloadParameters(BaseModel):
    """Typed parameters for the ``bootstrap_workload`` intent."""

    model_config = ConfigDict(extra="forbid")

    workload_name: Annotated[str, Field(pattern=r"^[a-z][a-z0-9-]{1,62}[a-z0-9]$")]
    environment: Environment
    cloud_provider: CloudProvider
    region: str = Field(min_length=1)
    team_ownership: str = Field(min_length=1)
    data_classification: DataClassification
    compliance_scope: list[str] = Field(min_length=1)
    cost_center: str | None = None


class Job(BaseModel):
    """Top-level job document (design doc §5.2, eight fields).

    ``parameters`` is kept as a generic mapping here; intent-specific
    structural validation happens in :func:`alz_schemas.validation.validate_job`
    via the per-intent parameters schema. Consumers that want typed access
    should instantiate the corresponding parameters model
    (e.g. :class:`BootstrapWorkloadParameters`) explicitly.
    """

    model_config = ConfigDict(extra="forbid")

    job_id: Annotated[str, Field(pattern=r"^[0-9A-HJKMNP-TV-Z]{26}$")]
    schema_version: Literal["1.0.0"]
    submitted_at: datetime
    submitted_by: Submitter
    correlation_id: str | None
    intent_type: IntentType
    parameters: dict[str, Any]
    standards_pack: PackRef
    policy_constraints: dict[str, Any]
    approval_policy: ApprovalPolicy
    evidence_requirements: list[str] = Field(min_length=1)
    signature: Signature
