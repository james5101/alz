"""Tests for plan canonical serialization and signing primitives."""

from __future__ import annotations

import base64
import copy
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from alz_schemas.signing import (
    SIGNED_PLAN_FIELDS,
    plan_signable_bytes,
    sign_plan,
    verify_plan_signature,
)


def test_signed_plan_fields_does_not_include_signatures() -> None:
    assert "signatures" not in SIGNED_PLAN_FIELDS


def test_signable_bytes_identical_with_and_without_signatures(
    signed_bootstrap_plan: dict[str, Any],
) -> None:
    without = {k: v for k, v in signed_bootstrap_plan.items() if k != "signatures"}
    assert plan_signable_bytes(signed_bootstrap_plan) == plan_signable_bytes(without)


def test_interpreter_signature_verifies(
    signed_bootstrap_plan: dict[str, Any],
    public_key: Ed25519PublicKey,
) -> None:
    sig = base64.b64decode(signed_bootstrap_plan["signatures"]["interpreter"]["value"])
    assert verify_plan_signature(signed_bootstrap_plan, sig, public_key) is True


def test_approver_signature_equals_interpreter_signature(
    unsigned_bootstrap_plan: dict[str, Any],
    sign_plan_fn,
) -> None:
    # In v1, interpreter and approvers sign identical bytes. With the same
    # key, they therefore produce identical signature values.
    signed = sign_plan_fn(unsigned_bootstrap_plan, approvers=2)
    interp_value = signed["signatures"]["interpreter"]["value"]
    for approver in signed["signatures"]["approvers"]:
        assert approver["value"] == interp_value


def test_verify_fails_on_tampered_operation(
    signed_bootstrap_plan: dict[str, Any],
    public_key: Ed25519PublicKey,
) -> None:
    tampered = copy.deepcopy(signed_bootstrap_plan)
    tampered["operations"][0]["inputs"]["region"] = "eu-west-1"
    sig = base64.b64decode(tampered["signatures"]["interpreter"]["value"])
    assert verify_plan_signature(tampered, sig, public_key) is False


def test_verify_fails_under_wrong_key(
    signed_bootstrap_plan: dict[str, Any],
) -> None:
    wrong = Ed25519PrivateKey.generate().public_key()
    sig = base64.b64decode(signed_bootstrap_plan["signatures"]["interpreter"]["value"])
    assert verify_plan_signature(signed_bootstrap_plan, sig, wrong) is False


def test_sign_plan_is_deterministic(
    unsigned_bootstrap_plan: dict[str, Any],
    private_key: Ed25519PrivateKey,
) -> None:
    # ed25519 signatures are deterministic by spec.
    a = sign_plan(unsigned_bootstrap_plan, private_key)
    b = sign_plan(unsigned_bootstrap_plan, private_key)
    assert a == b
