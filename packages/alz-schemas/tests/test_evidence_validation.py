"""Tests for evidence artifact structural and signature validation."""

from __future__ import annotations

import copy
from collections.abc import Callable
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from alz_schemas.evidence import EvidenceArtifact
from alz_schemas.validation import (
    SchemaValidationError,
    SignatureValidationError,
    validate_evidence,
    validate_evidence_structure,
)


def test_structure_accepts_valid_artifact(
    signed_evidence_artifact: dict[str, Any],
) -> None:
    validate_evidence_structure(signed_evidence_artifact)


def test_structure_rejects_bad_evidence_id(
    signed_evidence_artifact: dict[str, Any],
) -> None:
    bad = copy.deepcopy(signed_evidence_artifact)
    bad["evidence_id"] = "BadCapitalized"
    with pytest.raises(SchemaValidationError):
        validate_evidence_structure(bad)


def test_structure_rejects_unknown_producer_kind(
    signed_evidence_artifact: dict[str, Any],
) -> None:
    bad = copy.deepcopy(signed_evidence_artifact)
    bad["produced_by"]["kind"] = "interpreter"
    with pytest.raises(SchemaValidationError):
        validate_evidence_structure(bad)


def test_structure_rejects_missing_payload(
    signed_evidence_artifact: dict[str, Any],
) -> None:
    bad = copy.deepcopy(signed_evidence_artifact)
    del bad["payload"]
    with pytest.raises(SchemaValidationError):
        validate_evidence_structure(bad)


def test_structure_rejects_additional_properties(
    signed_evidence_artifact: dict[str, Any],
) -> None:
    bad = copy.deepcopy(signed_evidence_artifact)
    bad["extra"] = "nope"
    with pytest.raises(SchemaValidationError):
        validate_evidence_structure(bad)


def test_validate_returns_typed_artifact(
    signed_evidence_artifact: dict[str, Any],
    key_resolver: Callable[[str], Ed25519PublicKey],
) -> None:
    artifact = validate_evidence(signed_evidence_artifact, key_resolver)
    assert isinstance(artifact, EvidenceArtifact)
    assert artifact.evidence_id == "iam-policy-hashes"


def test_validate_rejects_unknown_key_id(
    signed_evidence_artifact: dict[str, Any],
    key_resolver: Callable[[str], Ed25519PublicKey],
) -> None:
    bad = copy.deepcopy(signed_evidence_artifact)
    bad["signature"]["key_id"] = "unknown-key"
    with pytest.raises(SignatureValidationError):
        validate_evidence(bad, key_resolver)


def test_validate_rejects_tampered_payload(
    signed_evidence_artifact: dict[str, Any],
    key_resolver: Callable[[str], Ed25519PublicKey],
) -> None:
    bad = copy.deepcopy(signed_evidence_artifact)
    bad["payload"]["workspace"] = "other-workspace"
    with pytest.raises(SignatureValidationError):
        validate_evidence(bad, key_resolver)


def test_validate_rejects_non_base64_signature_value(
    signed_evidence_artifact: dict[str, Any],
    key_resolver: Callable[[str], Ed25519PublicKey],
) -> None:
    bad = copy.deepcopy(signed_evidence_artifact)
    bad["signature"]["value"] = "!!!not-base64!!!"
    with pytest.raises(SignatureValidationError):
        validate_evidence(bad, key_resolver)
