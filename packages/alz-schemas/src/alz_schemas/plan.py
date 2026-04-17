"""Pydantic models for the v1 Plan schema.

The plan document is the interpret/execute boundary (design doc §4.4).
Interpret produces it; execute consumes it; attest consumes execution
results shaped by it. The JSON Schema files in ``alz_schemas.schemas`` are
authoritative; these models are typed wrappers around already-validated
plan documents.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Annotated, Any, Literal, Union

from pydantic import BaseModel, ConfigDict, Field

from alz_schemas.job import IntentType


# ---------------------------------------------------------------------------
# Shared primitives
# ---------------------------------------------------------------------------


HashStr = Annotated[str, Field(pattern=r"^sha256:[a-f0-9]{64}$")]
UlidStr = Annotated[str, Field(pattern=r"^[0-9A-HJKMNP-TV-Z]{26}$")]
OpIdStr = Annotated[str, Field(pattern=r"^op-[a-z0-9][a-z0-9-]{0,62}[a-z0-9]$")]
SemverStr = Annotated[str, Field(pattern=r"^\d+\.\d+\.\d+$")]


class TargetKind(str, Enum):
    WORKSPACE = "workspace"
    ACCOUNT = "account"
    RESOURCE = "resource"


class Target(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: TargetKind
    ref: str = Field(min_length=1)


# ---------------------------------------------------------------------------
# Operations (closed set for v1)
# ---------------------------------------------------------------------------


class ModuleRef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    source: str = Field(min_length=1)
    version: SemverStr
    hash: HashStr


class ApplyTerraformModuleOp(BaseModel):
    """The only mutating op in v1."""

    model_config = ConfigDict(extra="forbid")

    op: Literal["apply_terraform_module"]
    op_id: OpIdStr
    module: ModuleRef
    inputs: dict[str, Any]
    workspace: str = Field(min_length=1)
    depends_on: list[OpIdStr] = Field(default_factory=list)


class EvaluateRuleOp(BaseModel):
    model_config = ConfigDict(extra="forbid")

    op: Literal["evaluate_rule"]
    op_id: OpIdStr
    rule_id: str = Field(min_length=1)
    target: Target
    depends_on: list[OpIdStr] = Field(default_factory=list)


class CollectEvidenceOp(BaseModel):
    model_config = ConfigDict(extra="forbid")

    op: Literal["collect_evidence"]
    op_id: OpIdStr
    evidence_id: str = Field(min_length=1)
    target: Target
    depends_on: list[OpIdStr] = Field(default_factory=list)


Operation = Annotated[
    Union[ApplyTerraformModuleOp, EvaluateRuleOp, CollectEvidenceOp],
    Field(discriminator="op"),
]


#: Op types that mutate infrastructure. Execute stage must refuse these
#: when the plan's ``read_only`` flag is true.
MUTATING_OP_TYPES: frozenset[str] = frozenset({"apply_terraform_module"})


# ---------------------------------------------------------------------------
# Top-level plan structure
# ---------------------------------------------------------------------------


class ProducerKind(str, Enum):
    INTERPRETER = "interpreter"


class Producer(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: ProducerKind
    id: str = Field(min_length=1)
    version: str = Field(min_length=1)


class PackHashRef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    version: SemverStr
    hash: HashStr


class Lineage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    job_id: UlidStr
    job_digest: HashStr
    pack: PackHashRef


class EffectivePolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rules_enforced: list[str] = Field(min_length=1)
    customer_constraints: dict[str, Any]


class ReviewSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    estimated_monthly_cost_usd: float | None = Field(default=None, ge=0)
    touches_ous: list[str]
    touches_regions: list[str]
    rules_to_enforce_count: int = Field(ge=0)
    evidence_to_produce: list[str]


class InterpreterSignature(BaseModel):
    model_config = ConfigDict(extra="forbid")

    algorithm: Literal["ed25519"]
    key_id: str = Field(min_length=1)
    value: str = Field(min_length=1)


class ApproverSignature(BaseModel):
    """Approver signature.

    ``approved_at`` is stored for audit display but is NOT cryptographically
    bound in v1. If timing proofs matter, bind it in a future schema version.
    """

    model_config = ConfigDict(extra="forbid")

    algorithm: Literal["ed25519"]
    key_id: str = Field(min_length=1)
    value: str = Field(min_length=1)
    approved_at: datetime


class PlanSignatures(BaseModel):
    model_config = ConfigDict(extra="forbid")

    interpreter: InterpreterSignature
    approvers: list[ApproverSignature] = Field(default_factory=list)


class Plan(BaseModel):
    """The plan document — interpret's output, execute's input (design doc §4.4)."""

    model_config = ConfigDict(extra="forbid")

    plan_id: UlidStr
    plan_schema_version: Literal["1.0.0"]
    intent_type: IntentType
    produced_at: datetime
    produced_by: Producer
    lineage: Lineage
    read_only: bool
    effective_policy: EffectivePolicy
    operations: list[Operation] = Field(min_length=1)
    review_summary: ReviewSummary
    signatures: PlanSignatures
