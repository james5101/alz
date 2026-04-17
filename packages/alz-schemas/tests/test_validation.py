"""End-to-end validation tests for signed job documents."""

from __future__ import annotations

import copy
from collections.abc import Callable
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from alz_schemas.job import IntentType, Job
from alz_schemas.validation import (
    SchemaValidationError,
    SignatureValidationError,
    validate_job,
)


def test_valid_signed_job_returns_typed_model(
    signed_bootstrap_job: dict[str, Any],
    key_resolver: Callable[[str], Ed25519PublicKey],
) -> None:
    job = validate_job(signed_bootstrap_job, key_resolver)
    assert isinstance(job, Job)
    assert job.intent_type is IntentType.BOOTSTRAP_WORKLOAD
    assert job.parameters["workload_name"] == "payments-ledger"
    assert job.standards_pack.version == "2.3.1"


def test_unknown_intent_type_rejected(
    unsigned_bootstrap_job: dict[str, Any],
    sign_job_fn: Callable[[dict[str, Any]], dict[str, Any]],
    key_resolver: Callable[[str], Ed25519PublicKey],
) -> None:
    doc = copy.deepcopy(unsigned_bootstrap_job)
    doc["intent_type"] = "deploy_production"  # not in the closed enum
    signed = sign_job_fn(doc)
    with pytest.raises(SchemaValidationError):
        validate_job(signed, key_resolver)


def test_enum_intent_without_parameters_schema_rejected(
    unsigned_bootstrap_job: dict[str, Any],
    sign_job_fn: Callable[[dict[str, Any]], dict[str, Any]],
    key_resolver: Callable[[str], Ed25519PublicKey],
) -> None:
    # decommission_workload is in the enum but has no v1 parameters schema.
    doc = copy.deepcopy(unsigned_bootstrap_job)
    doc["intent_type"] = "decommission_workload"
    signed = sign_job_fn(doc)
    with pytest.raises(SchemaValidationError, match="no parameters schema"):
        validate_job(signed, key_resolver)


def test_missing_required_top_level_field_rejected(
    unsigned_bootstrap_job: dict[str, Any],
    sign_job_fn: Callable[[dict[str, Any]], dict[str, Any]],
    key_resolver: Callable[[str], Ed25519PublicKey],
) -> None:
    doc = copy.deepcopy(unsigned_bootstrap_job)
    del doc["job_id"]
    signed = sign_job_fn(doc)
    with pytest.raises(SchemaValidationError, match="job_id"):
        validate_job(signed, key_resolver)


def test_bad_parameter_enum_rejected(
    unsigned_bootstrap_job: dict[str, Any],
    sign_job_fn: Callable[[dict[str, Any]], dict[str, Any]],
    key_resolver: Callable[[str], Ed25519PublicKey],
) -> None:
    doc = copy.deepcopy(unsigned_bootstrap_job)
    doc["parameters"]["environment"] = "production"  # should be staging/prod/dev/sandbox
    signed = sign_job_fn(doc)
    with pytest.raises(SchemaValidationError, match="environment"):
        validate_job(signed, key_resolver)


def test_additional_parameter_rejected(
    unsigned_bootstrap_job: dict[str, Any],
    sign_job_fn: Callable[[dict[str, Any]], dict[str, Any]],
    key_resolver: Callable[[str], Ed25519PublicKey],
) -> None:
    doc = copy.deepcopy(unsigned_bootstrap_job)
    doc["parameters"]["launch_missiles"] = True
    signed = sign_job_fn(doc)
    with pytest.raises(SchemaValidationError):
        validate_job(signed, key_resolver)


def test_pack_version_must_be_pinned(
    unsigned_bootstrap_job: dict[str, Any],
    sign_job_fn: Callable[[dict[str, Any]], dict[str, Any]],
    key_resolver: Callable[[str], Ed25519PublicKey],
) -> None:
    doc = copy.deepcopy(unsigned_bootstrap_job)
    doc["standards_pack"]["version"] = "latest"
    signed = sign_job_fn(doc)
    with pytest.raises(SchemaValidationError):
        validate_job(signed, key_resolver)


def test_invalid_job_id_ulid_rejected(
    unsigned_bootstrap_job: dict[str, Any],
    sign_job_fn: Callable[[dict[str, Any]], dict[str, Any]],
    key_resolver: Callable[[str], Ed25519PublicKey],
) -> None:
    doc = copy.deepcopy(unsigned_bootstrap_job)
    doc["job_id"] = "not-a-ulid"
    signed = sign_job_fn(doc)
    with pytest.raises(SchemaValidationError, match="job_id"):
        validate_job(signed, key_resolver)


def test_tampered_field_after_signing_rejected(
    signed_bootstrap_job: dict[str, Any],
    key_resolver: Callable[[str], Ed25519PublicKey],
) -> None:
    doc = copy.deepcopy(signed_bootstrap_job)
    doc["submitted_by"]["id"] = "attacker@evil.example"  # changes signed bytes
    with pytest.raises(SignatureValidationError):
        validate_job(doc, key_resolver)


def test_unknown_signing_key_rejected(
    signed_bootstrap_job: dict[str, Any],
    key_resolver: Callable[[str], Ed25519PublicKey],
) -> None:
    doc = copy.deepcopy(signed_bootstrap_job)
    doc["signature"]["key_id"] = "rogue-key-id"
    with pytest.raises(SignatureValidationError, match="No public key"):
        validate_job(doc, key_resolver)


def test_malformed_base64_signature_rejected(
    signed_bootstrap_job: dict[str, Any],
    key_resolver: Callable[[str], Ed25519PublicKey],
) -> None:
    doc = copy.deepcopy(signed_bootstrap_job)
    doc["signature"]["value"] = "!!!not-base64!!!"
    with pytest.raises(SignatureValidationError, match="base64"):
        validate_job(doc, key_resolver)
