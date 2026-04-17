"""End-to-end validation tests for signed plan documents."""

from __future__ import annotations

import copy
from collections.abc import Callable
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from alz_schemas.plan import Plan
from alz_schemas.validation import (
    SchemaValidationError,
    SignatureValidationError,
    validate_plan,
)


def test_valid_signed_plan_returns_typed_model(
    signed_bootstrap_plan: dict[str, Any],
    key_resolver: Callable[[str], Ed25519PublicKey],
) -> None:
    plan = validate_plan(signed_bootstrap_plan, key_resolver)
    assert isinstance(plan, Plan)
    assert plan.read_only is False
    assert len(plan.operations) == 3
    # Discriminated union picked the right model for op index 0.
    assert plan.operations[0].op == "apply_terraform_module"


def test_plan_with_approvers_validates(
    unsigned_bootstrap_plan: dict[str, Any],
    sign_plan_fn: Callable[..., dict[str, Any]],
    key_resolver: Callable[[str], Ed25519PublicKey],
) -> None:
    signed = sign_plan_fn(unsigned_bootstrap_plan, approvers=2)
    plan = validate_plan(signed, key_resolver)
    assert len(plan.signatures.approvers) == 2


def test_missing_required_field_rejected(
    unsigned_bootstrap_plan: dict[str, Any],
    sign_plan_fn: Callable[..., dict[str, Any]],
    key_resolver: Callable[[str], Ed25519PublicKey],
) -> None:
    doc = copy.deepcopy(unsigned_bootstrap_plan)
    del doc["lineage"]
    signed = sign_plan_fn(doc)
    with pytest.raises(SchemaValidationError, match="lineage"):
        validate_plan(signed, key_resolver)


def test_unknown_op_type_rejected(
    unsigned_bootstrap_plan: dict[str, Any],
    sign_plan_fn: Callable[..., dict[str, Any]],
    key_resolver: Callable[[str], Ed25519PublicKey],
) -> None:
    doc = copy.deepcopy(unsigned_bootstrap_plan)
    doc["operations"][0]["op"] = "run_shell_command"  # not in closed set
    signed = sign_plan_fn(doc)
    with pytest.raises(SchemaValidationError):
        validate_plan(signed, key_resolver)


def test_op_missing_required_field_rejected(
    unsigned_bootstrap_plan: dict[str, Any],
    sign_plan_fn: Callable[..., dict[str, Any]],
    key_resolver: Callable[[str], Ed25519PublicKey],
) -> None:
    doc = copy.deepcopy(unsigned_bootstrap_plan)
    # Strip "module" from the apply_terraform_module op; base enum still
    # matches but the per-op schema should reject.
    del doc["operations"][0]["module"]
    signed = sign_plan_fn(doc)
    with pytest.raises(SchemaValidationError, match="module"):
        validate_plan(signed, key_resolver)


def test_bad_module_hash_format_rejected(
    unsigned_bootstrap_plan: dict[str, Any],
    sign_plan_fn: Callable[..., dict[str, Any]],
    key_resolver: Callable[[str], Ed25519PublicKey],
) -> None:
    doc = copy.deepcopy(unsigned_bootstrap_plan)
    doc["operations"][0]["module"]["hash"] = "sha1:deadbeef"  # wrong algo + too short
    signed = sign_plan_fn(doc)
    with pytest.raises(SchemaValidationError):
        validate_plan(signed, key_resolver)


def test_duplicate_op_id_rejected(
    unsigned_bootstrap_plan: dict[str, Any],
    sign_plan_fn: Callable[..., dict[str, Any]],
    key_resolver: Callable[[str], Ed25519PublicKey],
) -> None:
    doc = copy.deepcopy(unsigned_bootstrap_plan)
    doc["operations"][1]["op_id"] = doc["operations"][0]["op_id"]
    signed = sign_plan_fn(doc)
    with pytest.raises(SchemaValidationError, match="duplicate op_id"):
        validate_plan(signed, key_resolver)


def test_depends_on_unknown_op_id_rejected(
    unsigned_bootstrap_plan: dict[str, Any],
    sign_plan_fn: Callable[..., dict[str, Any]],
    key_resolver: Callable[[str], Ed25519PublicKey],
) -> None:
    doc = copy.deepcopy(unsigned_bootstrap_plan)
    doc["operations"][2]["depends_on"] = ["op-does-not-exist"]
    signed = sign_plan_fn(doc)
    with pytest.raises(SchemaValidationError, match="unknown op_id"):
        validate_plan(signed, key_resolver)


def test_read_only_plan_with_mutating_op_rejected(
    unsigned_bootstrap_plan: dict[str, Any],
    sign_plan_fn: Callable[..., dict[str, Any]],
    key_resolver: Callable[[str], Ed25519PublicKey],
) -> None:
    doc = copy.deepcopy(unsigned_bootstrap_plan)
    doc["read_only"] = True  # but still contains apply_terraform_module
    signed = sign_plan_fn(doc)
    with pytest.raises(SchemaValidationError, match="read_only plan"):
        validate_plan(signed, key_resolver)


def test_read_only_plan_with_only_read_ops_accepted(
    unsigned_bootstrap_plan: dict[str, Any],
    sign_plan_fn: Callable[..., dict[str, Any]],
    key_resolver: Callable[[str], Ed25519PublicKey],
) -> None:
    doc = copy.deepcopy(unsigned_bootstrap_plan)
    doc["read_only"] = True
    # Strip the mutating op; also strip depends_on that references it.
    doc["operations"] = [
        {
            "op": "evaluate_rule",
            "op_id": "op-eval-only",
            "rule_id": "iam-no-wildcard-actions",
            "target": {"type": "workspace", "ref": "payments-ledger-staging"},
        }
    ]
    signed = sign_plan_fn(doc)
    plan = validate_plan(signed, key_resolver)
    assert plan.read_only is True


def test_tampered_plan_signature_rejected(
    signed_bootstrap_plan: dict[str, Any],
    key_resolver: Callable[[str], Ed25519PublicKey],
) -> None:
    doc = copy.deepcopy(signed_bootstrap_plan)
    doc["operations"][0]["inputs"]["region"] = "eu-west-1"  # post-sign tamper
    with pytest.raises(SignatureValidationError, match="interpreter signature"):
        validate_plan(doc, key_resolver)


def test_unknown_interpreter_key_rejected(
    signed_bootstrap_plan: dict[str, Any],
    key_resolver: Callable[[str], Ed25519PublicKey],
) -> None:
    doc = copy.deepcopy(signed_bootstrap_plan)
    doc["signatures"]["interpreter"]["key_id"] = "rogue"
    with pytest.raises(SignatureValidationError, match="interpreter"):
        validate_plan(doc, key_resolver)


def test_unknown_approver_key_rejected(
    unsigned_bootstrap_plan: dict[str, Any],
    sign_plan_fn: Callable[..., dict[str, Any]],
    key_resolver: Callable[[str], Ed25519PublicKey],
) -> None:
    signed = sign_plan_fn(unsigned_bootstrap_plan, approvers=1)
    signed["signatures"]["approvers"][0]["key_id"] = "rogue"
    with pytest.raises(SignatureValidationError, match="approver\\[0\\]"):
        validate_plan(signed, key_resolver)


def test_malformed_base64_signature_rejected(
    signed_bootstrap_plan: dict[str, Any],
    key_resolver: Callable[[str], Ed25519PublicKey],
) -> None:
    doc = copy.deepcopy(signed_bootstrap_plan)
    doc["signatures"]["interpreter"]["value"] = "!!!not-base64!!!"
    with pytest.raises(SignatureValidationError, match="base64"):
        validate_plan(doc, key_resolver)
