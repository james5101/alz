"""Tests for canonical JSON and ed25519 signing primitives."""

from __future__ import annotations

import base64
import copy
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from alz_schemas.signing import (
    SIGNED_JOB_FIELDS,
    canonicalize,
    job_signable_bytes,
    sign_job,
    verify_job_signature,
)


def test_canonicalize_is_deterministic_across_key_orders() -> None:
    a = {"b": 1, "a": 2, "c": [3, 2, 1]}
    b = {"a": 2, "c": [3, 2, 1], "b": 1}
    assert canonicalize(a) == canonicalize(b)


def test_canonicalize_stable_across_nested_key_orders() -> None:
    a = {"outer": {"x": 1, "y": 2}}
    b = {"outer": {"y": 2, "x": 1}}
    assert canonicalize(a) == canonicalize(b)


def test_signed_fields_does_not_include_signature() -> None:
    assert "signature" not in SIGNED_JOB_FIELDS


def test_signable_bytes_identical_with_and_without_signature(
    signed_bootstrap_job: dict[str, Any],
) -> None:
    without_sig = {k: v for k, v in signed_bootstrap_job.items() if k != "signature"}
    assert job_signable_bytes(signed_bootstrap_job) == job_signable_bytes(without_sig)


def test_sign_verify_roundtrip(
    signed_bootstrap_job: dict[str, Any],
    public_key: Ed25519PublicKey,
) -> None:
    sig = base64.b64decode(signed_bootstrap_job["signature"]["value"])
    assert verify_job_signature(signed_bootstrap_job, sig, public_key) is True


def test_verify_fails_on_tampered_payload(
    signed_bootstrap_job: dict[str, Any],
    public_key: Ed25519PublicKey,
) -> None:
    tampered = copy.deepcopy(signed_bootstrap_job)
    tampered["submitted_by"]["id"] = "attacker@evil.example"
    sig = base64.b64decode(tampered["signature"]["value"])
    assert verify_job_signature(tampered, sig, public_key) is False


def test_verify_fails_under_wrong_key(
    signed_bootstrap_job: dict[str, Any],
) -> None:
    wrong_key = Ed25519PrivateKey.generate().public_key()
    sig = base64.b64decode(signed_bootstrap_job["signature"]["value"])
    assert verify_job_signature(signed_bootstrap_job, sig, wrong_key) is False


def test_sign_is_deterministic(
    unsigned_bootstrap_job: dict[str, Any],
    private_key: Ed25519PrivateKey,
) -> None:
    # ed25519 signatures are deterministic by spec: same key + same message
    # must always produce the same signature.
    sig_a = sign_job(unsigned_bootstrap_job, private_key)
    sig_b = sign_job(unsigned_bootstrap_job, private_key)
    assert sig_a == sig_b
