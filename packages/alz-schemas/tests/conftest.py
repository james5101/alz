"""Shared test fixtures for job and plan validation.

The test keypair is generated fresh per session and never persisted. For
simplicity every role (job submitter, plan interpreter, plan approver)
uses the same keypair in tests — tests verify signing/validation
mechanics, not key-separation policy.
"""

from __future__ import annotations

import base64
import copy
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from alz_schemas.signing import sign_evidence, sign_job, sign_plan

FIXTURES_DIR = Path(__file__).parent / "fixtures"
TEST_KEY_ID = "test-key-2026-q2"


# ---------------------------------------------------------------------------
# Key material
# ---------------------------------------------------------------------------


@pytest.fixture(scope="session")
def private_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


@pytest.fixture(scope="session")
def public_key(private_key: Ed25519PrivateKey) -> Ed25519PublicKey:
    return private_key.public_key()


@pytest.fixture(scope="session")
def key_resolver(
    public_key: Ed25519PublicKey,
) -> Callable[[str], Ed25519PublicKey]:
    def resolve(key_id: str) -> Ed25519PublicKey:
        if key_id != TEST_KEY_ID:
            raise KeyError(key_id)
        return public_key

    return resolve


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _load_yaml(name: str) -> dict[str, Any]:
    with (FIXTURES_DIR / name).open(encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def _json_normalize(value: Any) -> Any:
    """Convert YAML-parsed values to JSON-compatible forms.

    ``yaml.safe_load`` turns ISO 8601 timestamps into ``datetime`` objects
    which ``rfc8785`` can't serialize. Convert back to canonical strings.
    """
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.isoformat().replace("+00:00", "Z")
    if isinstance(value, dict):
        return {k: _json_normalize(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_json_normalize(v) for v in value]
    return value


# ---------------------------------------------------------------------------
# Job fixtures
# ---------------------------------------------------------------------------


def _finalize_and_sign_job(
    doc: dict[str, Any], private_key: Ed25519PrivateKey
) -> dict[str, Any]:
    normalized = _json_normalize(copy.deepcopy(doc))
    assert isinstance(normalized, dict)
    normalized.pop("signature", None)
    signature_bytes = sign_job(normalized, private_key)
    normalized["signature"] = {
        "algorithm": "ed25519",
        "key_id": TEST_KEY_ID,
        "value": base64.b64encode(signature_bytes).decode("ascii"),
    }
    return normalized


@pytest.fixture
def unsigned_bootstrap_job() -> dict[str, Any]:
    return _json_normalize(copy.deepcopy(_load_yaml("valid_bootstrap.yaml")))


@pytest.fixture
def signed_bootstrap_job(
    unsigned_bootstrap_job: dict[str, Any],
    private_key: Ed25519PrivateKey,
) -> dict[str, Any]:
    return _finalize_and_sign_job(unsigned_bootstrap_job, private_key)


@pytest.fixture
def sign_job_fn(
    private_key: Ed25519PrivateKey,
) -> Callable[[dict[str, Any]], dict[str, Any]]:
    def _sign(doc: dict[str, Any]) -> dict[str, Any]:
        return _finalize_and_sign_job(doc, private_key)

    return _sign


# ---------------------------------------------------------------------------
# Plan fixtures
# ---------------------------------------------------------------------------


def _finalize_and_sign_plan(
    doc: dict[str, Any],
    private_key: Ed25519PrivateKey,
    *,
    approvers: int = 0,
) -> dict[str, Any]:
    normalized = _json_normalize(copy.deepcopy(doc))
    assert isinstance(normalized, dict)
    normalized.pop("signatures", None)

    # All signers sign identical canonical bytes (§4.4 simplification in v1).
    payload_sig = sign_plan(normalized, private_key)
    encoded = base64.b64encode(payload_sig).decode("ascii")

    normalized["signatures"] = {
        "interpreter": {
            "algorithm": "ed25519",
            "key_id": TEST_KEY_ID,
            "value": encoded,
        },
        "approvers": [
            {
                "algorithm": "ed25519",
                "key_id": TEST_KEY_ID,
                "value": encoded,
                "approved_at": f"2026-04-16T15:{i:02d}:00Z",
            }
            for i in range(approvers)
        ],
    }
    return normalized


@pytest.fixture
def unsigned_bootstrap_plan() -> dict[str, Any]:
    return _json_normalize(copy.deepcopy(_load_yaml("valid_bootstrap_plan.yaml")))


@pytest.fixture
def signed_bootstrap_plan(
    unsigned_bootstrap_plan: dict[str, Any],
    private_key: Ed25519PrivateKey,
) -> dict[str, Any]:
    """Bootstrap plan with interpreter signature only (no approvers)."""
    return _finalize_and_sign_plan(unsigned_bootstrap_plan, private_key, approvers=0)


@pytest.fixture
def sign_plan_fn(
    private_key: Ed25519PrivateKey,
) -> Callable[..., dict[str, Any]]:
    def _sign(doc: dict[str, Any], *, approvers: int = 0) -> dict[str, Any]:
        return _finalize_and_sign_plan(doc, private_key, approvers=approvers)

    return _sign


# ---------------------------------------------------------------------------
# Evidence artifact fixtures
# ---------------------------------------------------------------------------


def _finalize_and_sign_evidence(
    doc: dict[str, Any], private_key: Ed25519PrivateKey
) -> dict[str, Any]:
    normalized = _json_normalize(copy.deepcopy(doc))
    assert isinstance(normalized, dict)
    normalized.pop("signature", None)
    signature_bytes = sign_evidence(normalized, private_key)
    normalized["signature"] = {
        "algorithm": "ed25519",
        "key_id": TEST_KEY_ID,
        "value": base64.b64encode(signature_bytes).decode("ascii"),
    }
    return normalized


@pytest.fixture
def unsigned_evidence_artifact() -> dict[str, Any]:
    return _json_normalize(copy.deepcopy(_load_yaml("valid_evidence_artifact.yaml")))


@pytest.fixture
def signed_evidence_artifact(
    unsigned_evidence_artifact: dict[str, Any],
    private_key: Ed25519PrivateKey,
) -> dict[str, Any]:
    return _finalize_and_sign_evidence(unsigned_evidence_artifact, private_key)


@pytest.fixture
def sign_evidence_fn(
    private_key: Ed25519PrivateKey,
) -> Callable[[dict[str, Any]], dict[str, Any]]:
    def _sign(doc: dict[str, Any]) -> dict[str, Any]:
        return _finalize_and_sign_evidence(doc, private_key)

    return _sign
