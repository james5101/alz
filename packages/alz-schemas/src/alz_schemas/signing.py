"""Canonical serialization and ed25519 signing for job and plan documents.

Per the Agentic Landing Zones architecture (design doc §4.4, §5.2), jobs
and plans carry detached ed25519 signatures over RFC 8785 canonical JSON
of their signable fields.

- A **job** has a single signature over fields 1–7 (the ``signature``
  block itself is excluded from signing).
- A **plan** has an interpreter signature plus zero-or-more approver
  signatures. All signers sign the same canonical bytes — everything in
  the plan except the ``signatures`` block.

These primitives operate on plain dicts whose values are already
JSON-compatible (strings, numbers, bools, None, lists, dicts). Callers
are responsible for normalization (e.g. converting ``datetime`` to ISO
8601 strings) before calling in.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

#: Job fields covered by the signature (design doc §5.2). The eighth field
#: (``signature``) is deliberately excluded.
SIGNED_JOB_FIELDS: tuple[str, ...] = (
    "job_id",
    "schema_version",
    "submitted_at",
    "submitted_by",
    "correlation_id",
    "intent_type",
    "parameters",
    "standards_pack",
    "policy_constraints",
    "approval_policy",
    "evidence_requirements",
)

#: Plan fields covered by signatures. The ``signatures`` block is
#: deliberately excluded. All signers — interpreter and each approver —
#: sign the same canonical bytes, derived from these fields.
SIGNED_PLAN_FIELDS: tuple[str, ...] = (
    "plan_id",
    "plan_schema_version",
    "intent_type",
    "produced_at",
    "produced_by",
    "lineage",
    "read_only",
    "effective_policy",
    "operations",
    "review_summary",
)

#: Evidence-artifact fields covered by the signature. The ``signature``
#: block is deliberately excluded.
SIGNED_EVIDENCE_FIELDS: tuple[str, ...] = (
    "evidence_artifact_id",
    "evidence_schema_version",
    "evidence_id",
    "job_id",
    "plan_id",
    "produced_at",
    "produced_by",
    "payload",
)


def canonicalize(doc: Mapping[str, Any]) -> bytes:
    """Return RFC 8785 (JCS) canonical JSON bytes of ``doc``.

    Deterministic: the same logical document always yields the same bytes,
    regardless of input key order.
    """
    return rfc8785.dumps(dict(doc))


def _project(doc: Mapping[str, Any], fields: tuple[str, ...]) -> dict[str, Any]:
    return {k: doc[k] for k in fields if k in doc}


# ---------------------------------------------------------------------------
# Job signing
# ---------------------------------------------------------------------------


def job_signable_bytes(job_doc: Mapping[str, Any]) -> bytes:
    """Canonical bytes that a job signature covers."""
    return canonicalize(_project(job_doc, SIGNED_JOB_FIELDS))


def sign_job(job_doc: Mapping[str, Any], private_key: Ed25519PrivateKey) -> bytes:
    """Produce an ed25519 signature over the canonical signable bytes of a job."""
    return private_key.sign(job_signable_bytes(job_doc))


def verify_job_signature(
    job_doc: Mapping[str, Any],
    signature: bytes,
    public_key: Ed25519PublicKey,
) -> bool:
    """Return True iff ``signature`` verifies against the canonical job bytes."""
    try:
        public_key.verify(signature, job_signable_bytes(job_doc))
    except InvalidSignature:
        return False
    return True


# ---------------------------------------------------------------------------
# Plan signing
# ---------------------------------------------------------------------------


def plan_signable_bytes(plan_doc: Mapping[str, Any]) -> bytes:
    """Canonical bytes that every plan signature (interpreter or approver) covers."""
    return canonicalize(_project(plan_doc, SIGNED_PLAN_FIELDS))


def sign_plan(plan_doc: Mapping[str, Any], private_key: Ed25519PrivateKey) -> bytes:
    """Produce an ed25519 signature over the canonical signable bytes of a plan.

    The same function serves interpreter and approvers — they all sign
    identical bytes. The caller decides which signature slot to place the
    result in.
    """
    return private_key.sign(plan_signable_bytes(plan_doc))


def verify_plan_signature(
    plan_doc: Mapping[str, Any],
    signature: bytes,
    public_key: Ed25519PublicKey,
) -> bool:
    """Return True iff ``signature`` verifies against the canonical plan bytes."""
    try:
        public_key.verify(signature, plan_signable_bytes(plan_doc))
    except InvalidSignature:
        return False
    return True


# ---------------------------------------------------------------------------
# Evidence artifact signing
# ---------------------------------------------------------------------------


def evidence_signable_bytes(artifact: Mapping[str, Any]) -> bytes:
    """Canonical bytes that an evidence artifact's signature covers."""
    return canonicalize(_project(artifact, SIGNED_EVIDENCE_FIELDS))


def sign_evidence(
    artifact: Mapping[str, Any], private_key: Ed25519PrivateKey
) -> bytes:
    """Produce an ed25519 signature over the canonical evidence artifact bytes."""
    return private_key.sign(evidence_signable_bytes(artifact))


def verify_evidence_signature(
    artifact: Mapping[str, Any],
    signature: bytes,
    public_key: Ed25519PublicKey,
) -> bool:
    """Return True iff ``signature`` verifies against the canonical evidence bytes."""
    try:
        public_key.verify(signature, evidence_signable_bytes(artifact))
    except InvalidSignature:
        return False
    return True
