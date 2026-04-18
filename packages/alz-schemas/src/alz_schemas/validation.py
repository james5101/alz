"""Entry points for validating signed job and plan documents.

Validation is two-pass for both document types:

Jobs:
  1. Base :file:`job.schema.json` structure, then the per-``intent_type``
     parameters schema.
  2. Signature: base64-decode ``signature.value``, verify against the
     canonical signable bytes using the public key resolved from
     ``signature.key_id``.

Plans:
  1. Base :file:`plan.schema.json` structure, then each operation against
     its per-``op`` schema, plus integrity checks (unique ``op_id``\\ s,
     well-formed ``depends_on``, ``read_only`` excludes mutating ops).
  2. Signatures: interpreter first, then each approver. All verify
     against the same canonical plan bytes.

Schema validation is deliberately purely structural. Semantic checks
(does the pack exist? is the approval policy satisfied?) are the
interpreter's and approval gate's responsibilities.
"""

from __future__ import annotations

import base64
import json
from collections.abc import Callable, Mapping
from functools import cache
from importlib import resources
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import Draft202012Validator

from alz_schemas.evidence import EvidenceArtifact
from alz_schemas.job import Job
from alz_schemas.pack import (
    Control,
    EvidenceDefinition,
    IntentDefinition,
    ModuleDefinition,
    PackManifest,
    Rule,
)
from alz_schemas.plan import MUTATING_OP_TYPES, Plan
from alz_schemas.signing import (
    verify_evidence_signature,
    verify_job_signature,
    verify_plan_signature,
)


class ValidationError(Exception):
    """Base class for document validation failures (jobs and plans)."""


class SchemaValidationError(ValidationError):
    """The document failed structural validation against a JSON Schema."""


class SignatureValidationError(ValidationError):
    """A signature could not be verified, or the signing key is unknown."""


#: Callable that maps a ``key_id`` to the Ed25519 public key used to verify
#: signatures produced by that key. Raises :class:`KeyError` for unknown ids.
PublicKeyResolver = Callable[[str], Ed25519PublicKey]


# ---------------------------------------------------------------------------
# Schema loading (cached, lazy)
# ---------------------------------------------------------------------------


@cache
def _job_schema() -> dict[str, Any]:
    text = (resources.files("alz_schemas.schemas") / "job.schema.json").read_text(
        encoding="utf-8"
    )
    return json.loads(text)


@cache
def _parameters_schemas() -> dict[str, dict[str, Any]]:
    """Map of ``intent_type`` → JSON Schema for that intent's parameters."""
    params_dir = resources.files("alz_schemas.schemas") / "parameters"
    return {
        "bootstrap_workload": json.loads(
            (params_dir / "bootstrap_workload.schema.json").read_text(encoding="utf-8")
        ),
    }


@cache
def _plan_schema() -> dict[str, Any]:
    text = (resources.files("alz_schemas.schemas") / "plan.schema.json").read_text(
        encoding="utf-8"
    )
    return json.loads(text)


@cache
def _operation_schemas() -> dict[str, dict[str, Any]]:
    """Map of ``op`` → JSON Schema for that operation type."""
    ops_dir = resources.files("alz_schemas.schemas") / "operations"
    return {
        "apply_terraform_module": json.loads(
            (ops_dir / "apply_terraform_module.schema.json").read_text(encoding="utf-8")
        ),
        "evaluate_rule": json.loads(
            (ops_dir / "evaluate_rule.schema.json").read_text(encoding="utf-8")
        ),
        "collect_evidence": json.loads(
            (ops_dir / "collect_evidence.schema.json").read_text(encoding="utf-8")
        ),
    }


@cache
def _evidence_schema() -> dict[str, Any]:
    text = (
        resources.files("alz_schemas.schemas") / "evidence_artifact.schema.json"
    ).read_text(encoding="utf-8")
    return json.loads(text)


@cache
def _pack_manifest_schema() -> dict[str, Any]:
    text = (resources.files("alz_schemas.schemas") / "pack.schema.json").read_text(
        encoding="utf-8"
    )
    return json.loads(text)


@cache
def _pack_layer_schemas() -> dict[str, dict[str, Any]]:
    """Map of layer label → JSON Schema for that layer's files."""
    layers_dir = resources.files("alz_schemas.schemas") / "pack_layers"
    return {
        "control": json.loads(
            (layers_dir / "control.schema.json").read_text(encoding="utf-8")
        ),
        "rule": json.loads(
            (layers_dir / "rule.schema.json").read_text(encoding="utf-8")
        ),
        "module": json.loads(
            (layers_dir / "module.schema.json").read_text(encoding="utf-8")
        ),
        "evidence": json.loads(
            (layers_dir / "evidence.schema.json").read_text(encoding="utf-8")
        ),
        "intent": json.loads(
            (layers_dir / "intent.schema.json").read_text(encoding="utf-8")
        ),
    }


def _format_errors(prefix: str, errors: list[Any]) -> str:
    parts = []
    for err in errors:
        path = ".".join(str(p) for p in err.absolute_path) or "<root>"
        parts.append(f"{prefix}{path}: {err.message}")
    return "; ".join(parts)


# ---------------------------------------------------------------------------
# Job validation
# ---------------------------------------------------------------------------


def validate_job_structure(doc: Mapping[str, Any]) -> None:
    """Validate a job's structural shape. Raises on failure; returns None otherwise."""
    job_errors = sorted(
        Draft202012Validator(_job_schema()).iter_errors(doc),
        key=lambda e: list(e.absolute_path),
    )
    if job_errors:
        raise SchemaValidationError(
            f"Job failed schema validation: {_format_errors('', job_errors)}"
        )

    intent_type = doc["intent_type"]
    params_schema = _parameters_schemas().get(intent_type)
    if params_schema is None:
        raise SchemaValidationError(
            f"intent_type={intent_type!r} has no parameters schema in v1. "
            "The intent is reserved in the closed enum but not yet implemented."
        )
    params_errors = sorted(
        Draft202012Validator(params_schema).iter_errors(doc["parameters"]),
        key=lambda e: list(e.absolute_path),
    )
    if params_errors:
        raise SchemaValidationError(
            "Job parameters failed validation: "
            f"{_format_errors('parameters.', params_errors)}"
        )


def validate_job(doc: Mapping[str, Any], key_resolver: PublicKeyResolver) -> Job:
    """Validate structure + signature and return the typed :class:`Job`."""
    validate_job_structure(doc)

    sig_block = doc["signature"]
    key_id = sig_block["key_id"]
    try:
        public_key = key_resolver(key_id)
    except KeyError as exc:
        raise SignatureValidationError(
            f"No public key registered for key_id={key_id!r}."
        ) from exc

    try:
        signature_bytes = base64.b64decode(sig_block["value"], validate=True)
    except (ValueError, TypeError) as exc:
        raise SignatureValidationError(
            f"Signature value is not valid base64: {exc}"
        ) from exc

    if not verify_job_signature(doc, signature_bytes, public_key):
        raise SignatureValidationError(
            "Signature does not verify against the canonical job payload."
        )

    return Job.model_validate(doc)


# ---------------------------------------------------------------------------
# Plan validation
# ---------------------------------------------------------------------------


def _check_op_id_uniqueness(operations: list[Mapping[str, Any]]) -> None:
    seen: set[str] = set()
    for idx, op in enumerate(operations):
        op_id = op["op_id"]
        if op_id in seen:
            raise SchemaValidationError(
                f"operations[{idx}]: duplicate op_id {op_id!r}."
            )
        seen.add(op_id)


def _check_depends_on_references(operations: list[Mapping[str, Any]]) -> None:
    op_ids = {op["op_id"] for op in operations}
    for idx, op in enumerate(operations):
        for dep in op.get("depends_on", []):
            if dep not in op_ids:
                raise SchemaValidationError(
                    f"operations[{idx}]: depends_on references unknown op_id {dep!r}."
                )


def _check_read_only_excludes_mutating(doc: Mapping[str, Any]) -> None:
    if not doc.get("read_only", False):
        return
    for idx, op in enumerate(doc["operations"]):
        if op["op"] in MUTATING_OP_TYPES:
            raise SchemaValidationError(
                f"operations[{idx}]: mutating op {op['op']!r} is not allowed "
                "in a read_only plan."
            )


def validate_plan_structure(doc: Mapping[str, Any]) -> None:
    """Validate a plan's structural shape + integrity. Raises on failure."""
    base_errors = sorted(
        Draft202012Validator(_plan_schema()).iter_errors(doc),
        key=lambda e: list(e.absolute_path),
    )
    if base_errors:
        raise SchemaValidationError(
            f"Plan failed schema validation: {_format_errors('', base_errors)}"
        )

    op_schemas = _operation_schemas()
    for idx, op in enumerate(doc["operations"]):
        op_type = op["op"]
        op_schema = op_schemas.get(op_type)
        if op_schema is None:
            # Base schema's enum check should already have caught this.
            raise SchemaValidationError(
                f"operations[{idx}]: unknown op type {op_type!r}."
            )
        op_errors = sorted(
            Draft202012Validator(op_schema).iter_errors(op),
            key=lambda e: list(e.absolute_path),
        )
        if op_errors:
            raise SchemaValidationError(
                "Plan operation failed validation: "
                f"{_format_errors(f'operations[{idx}].', op_errors)}"
            )

    _check_op_id_uniqueness(doc["operations"])
    _check_depends_on_references(doc["operations"])
    _check_read_only_excludes_mutating(doc)


def _verify_one_signature(
    plan_doc: Mapping[str, Any],
    sig_block: Mapping[str, Any],
    key_resolver: PublicKeyResolver,
    label: str,
) -> None:
    key_id = sig_block["key_id"]
    try:
        public_key = key_resolver(key_id)
    except KeyError as exc:
        raise SignatureValidationError(
            f"No public key registered for {label} key_id={key_id!r}."
        ) from exc

    try:
        signature_bytes = base64.b64decode(sig_block["value"], validate=True)
    except (ValueError, TypeError) as exc:
        raise SignatureValidationError(
            f"{label} signature value is not valid base64: {exc}"
        ) from exc

    if not verify_plan_signature(plan_doc, signature_bytes, public_key):
        raise SignatureValidationError(
            f"{label} signature does not verify against the canonical plan payload."
        )


def validate_plan(doc: Mapping[str, Any], key_resolver: PublicKeyResolver) -> Plan:
    """Validate structure + all signatures and return the typed :class:`Plan`.

    Verifies the interpreter signature and every approver signature. Does
    NOT check whether the number of approvers satisfies the job's approval
    policy — that is the approval gate's responsibility, not this module's.
    """
    validate_plan_structure(doc)

    sigs = doc["signatures"]
    _verify_one_signature(doc, sigs["interpreter"], key_resolver, "interpreter")
    for idx, approver_sig in enumerate(sigs.get("approvers", [])):
        _verify_one_signature(doc, approver_sig, key_resolver, f"approver[{idx}]")

    return Plan.model_validate(doc)


# ---------------------------------------------------------------------------
# Evidence artifact validation
# ---------------------------------------------------------------------------


def validate_evidence_structure(doc: Mapping[str, Any]) -> None:
    """Validate an evidence artifact's envelope shape. Raises on failure."""
    errors = sorted(
        Draft202012Validator(_evidence_schema()).iter_errors(doc),
        key=lambda e: list(e.absolute_path),
    )
    if errors:
        raise SchemaValidationError(
            f"Evidence artifact failed schema validation: {_format_errors('', errors)}"
        )


def validate_evidence(
    doc: Mapping[str, Any], key_resolver: PublicKeyResolver
) -> EvidenceArtifact:
    """Validate structure + signature and return the typed :class:`EvidenceArtifact`.

    Per-``evidence_id`` payload schema validation is deliberately out of
    scope here; the control plane / runner wires that in using the pack's
    evidence definition.
    """
    validate_evidence_structure(doc)

    sig_block = doc["signature"]
    key_id = sig_block["key_id"]
    try:
        public_key = key_resolver(key_id)
    except KeyError as exc:
        raise SignatureValidationError(
            f"No public key registered for key_id={key_id!r}."
        ) from exc

    try:
        signature_bytes = base64.b64decode(sig_block["value"], validate=True)
    except (ValueError, TypeError) as exc:
        raise SignatureValidationError(
            f"Evidence signature value is not valid base64: {exc}"
        ) from exc

    if not verify_evidence_signature(doc, signature_bytes, public_key):
        raise SignatureValidationError(
            "Signature does not verify against the canonical evidence payload."
        )

    return EvidenceArtifact.model_validate(doc)


# ---------------------------------------------------------------------------
# Pack validation
# ---------------------------------------------------------------------------


def _run_validator(
    schema: Mapping[str, Any], doc: Mapping[str, Any], label: str
) -> None:
    errors = sorted(
        Draft202012Validator(schema).iter_errors(doc),
        key=lambda e: list(e.absolute_path),
    )
    if errors:
        raise SchemaValidationError(
            f"{label} failed schema validation: {_format_errors('', errors)}"
        )


def validate_pack_manifest(doc: Mapping[str, Any]) -> PackManifest:
    """Validate ``pack.yaml`` against the manifest schema."""
    _run_validator(_pack_manifest_schema(), doc, "Pack manifest")
    return PackManifest.model_validate(doc)


def validate_pack_control(doc: Mapping[str, Any]) -> Control:
    """Validate a single control file."""
    _run_validator(_pack_layer_schemas()["control"], doc, "Control")
    return Control.model_validate(doc)


def validate_pack_rule(doc: Mapping[str, Any]) -> Rule:
    """Validate a single rule file."""
    _run_validator(_pack_layer_schemas()["rule"], doc, "Rule")
    return Rule.model_validate(doc)


def validate_pack_module(doc: Mapping[str, Any]) -> ModuleDefinition:
    """Validate a single module file."""
    _run_validator(_pack_layer_schemas()["module"], doc, "Module")
    return ModuleDefinition.model_validate(doc)


def validate_pack_evidence(doc: Mapping[str, Any]) -> EvidenceDefinition:
    """Validate a single evidence file."""
    _run_validator(_pack_layer_schemas()["evidence"], doc, "Evidence")
    return EvidenceDefinition.model_validate(doc)


def validate_pack_intent(doc: Mapping[str, Any]) -> IntentDefinition:
    """Validate a single intent file."""
    _run_validator(_pack_layer_schemas()["intent"], doc, "Intent")
    return IntentDefinition.model_validate(doc)
