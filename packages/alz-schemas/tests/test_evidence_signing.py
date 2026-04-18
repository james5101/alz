"""Tests for evidence artifact canonical serialization and signing."""

from __future__ import annotations

import base64
import copy
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from alz_schemas.signing import (
    SIGNED_EVIDENCE_FIELDS,
    evidence_signable_bytes,
    sign_evidence,
    verify_evidence_signature,
)


def test_signed_evidence_fields_does_not_include_signature() -> None:
    assert "signature" not in SIGNED_EVIDENCE_FIELDS


def test_signable_bytes_identical_with_and_without_signature(
    signed_evidence_artifact: dict[str, Any],
) -> None:
    without = {k: v for k, v in signed_evidence_artifact.items() if k != "signature"}
    assert evidence_signable_bytes(signed_evidence_artifact) == evidence_signable_bytes(
        without
    )


def test_signature_verifies(
    signed_evidence_artifact: dict[str, Any],
    public_key: Ed25519PublicKey,
) -> None:
    sig = base64.b64decode(signed_evidence_artifact["signature"]["value"])
    assert verify_evidence_signature(signed_evidence_artifact, sig, public_key) is True


def test_verify_fails_on_tampered_payload(
    signed_evidence_artifact: dict[str, Any],
    public_key: Ed25519PublicKey,
) -> None:
    tampered = copy.deepcopy(signed_evidence_artifact)
    tampered["payload"]["workspace"] = "other-workspace"
    sig = base64.b64decode(tampered["signature"]["value"])
    assert verify_evidence_signature(tampered, sig, public_key) is False


def test_verify_fails_under_wrong_key(
    signed_evidence_artifact: dict[str, Any],
) -> None:
    wrong = Ed25519PrivateKey.generate().public_key()
    sig = base64.b64decode(signed_evidence_artifact["signature"]["value"])
    assert verify_evidence_signature(signed_evidence_artifact, sig, wrong) is False


def test_sign_evidence_is_deterministic(
    unsigned_evidence_artifact: dict[str, Any],
    private_key: Ed25519PrivateKey,
) -> None:
    a = sign_evidence(unsigned_evidence_artifact, private_key)
    b = sign_evidence(unsigned_evidence_artifact, private_key)
    assert a == b
