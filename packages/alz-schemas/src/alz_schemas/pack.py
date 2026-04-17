"""Pydantic models and loader for standards packs (design doc §6).

A pack is a directory with a ``pack.yaml`` manifest and five layer
directories:

- ``controls/``   authoritative framework-control records
- ``rules/``      checkable requirements
- ``modules/``    pinned Terraform module references
- ``evidence/``   evidence-artifact schemas and collection methods
- ``intents/``    top-level composition per intent

The JSON Schema files in ``alz_schemas.schemas.pack_layers`` are
authoritative. These models are typed wrappers; the :func:`load_pack`
function does structural validation + cross-reference integrity.
"""

from __future__ import annotations

import hashlib
from enum import Enum
from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

from alz_schemas.job import IntentType
from alz_schemas.signing import canonicalize

HashStr = Annotated[str, Field(pattern=r"^sha256:[a-f0-9]{64}$")]
SemverStr = Annotated[str, Field(pattern=r"^\d+\.\d+\.\d+$")]


# ---------------------------------------------------------------------------
# Layer models
# ---------------------------------------------------------------------------


class PackManifest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: Annotated[str, Field(pattern=r"^[a-z][a-z0-9-]*[a-z0-9]$")]
    version: SemverStr
    schema_version: Literal["1.0.0"]
    framework: str = Field(min_length=1)
    framework_version: str = Field(min_length=1)
    cloud_providers: list[Literal["aws"]] = Field(min_length=1)
    supported_intents: list[IntentType] = Field(min_length=1)
    description: str | None = None


class Control(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: Annotated[str, Field(pattern=r"^[A-Z][A-Z0-9.-]*[A-Z0-9]$")]
    framework: str = Field(min_length=1)
    framework_version: str = Field(min_length=1)
    title: str = Field(min_length=1)
    statement: str = Field(min_length=1)
    category: str = Field(min_length=1)
    audit_artifacts_required: list[str] = Field(default_factory=list)
    related_controls: list[str] = Field(default_factory=list)
    source: str | None = None


class EnforcementMode(str, Enum):
    DENY = "deny"
    WARN = "warn"


class CheckType(str, Enum):
    POLICY = "policy"
    RUNTIME = "runtime"
    COMPOSITE = "composite"


class Enforcement(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: EnforcementMode
    check_type: CheckType
    expression: dict[str, Any]


class Rule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: Annotated[str, Field(pattern=r"^[a-z][a-z0-9_-]*[a-z0-9]$")]
    satisfies_controls: list[str] = Field(min_length=1)
    applicable_when: dict[str, Any] = Field(default_factory=dict)
    enforcement: Enforcement
    rationale: str = Field(min_length=1)
    remediation_hint: str | None = None
    exceptions_allowed: bool = False


class ModuleInputs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    required: list[str] = Field(default_factory=list)
    optional: list[str] = Field(default_factory=list)


class ModuleDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: Annotated[str, Field(pattern=r"^[a-z][a-z0-9-]*[a-z0-9]$")]
    module_source: str = Field(min_length=1)
    module_version: SemverStr
    module_hash: HashStr
    implements_rules: list[str] = Field(min_length=1)
    applicable_when: dict[str, Any] = Field(default_factory=dict)
    inputs: ModuleInputs
    outputs_attestations: list[str] = Field(default_factory=list)


class EvidenceSigning(BaseModel):
    model_config = ConfigDict(extra="forbid")

    required: bool
    algorithm: Literal["ed25519"]
    signer: str = Field(min_length=1)


class CollectionMethod(BaseModel):
    model_config = ConfigDict(extra="allow")

    type: Literal["aws-sdk", "terraform-output", "file-read"]


class EvidenceDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: Annotated[str, Field(pattern=r"^[a-z][a-z0-9_-]*[a-z0-9]$")]
    satisfies_controls: list[str] = Field(min_length=1)
    produced_by_modules: list[str] = Field(default_factory=list)
    schema: dict[str, Any]
    collection_method: CollectionMethod
    signing: EvidenceSigning


class Modules(BaseModel):
    model_config = ConfigDict(extra="forbid")

    primary: str = Field(min_length=1)
    additional: list[str] = Field(default_factory=list)


class ConditionalEnforce(BaseModel):
    model_config = ConfigDict(extra="forbid")

    when: dict[str, Any]
    enforce: list[str] = Field(min_length=1)


class ConditionalCollect(BaseModel):
    model_config = ConfigDict(extra="forbid")

    when: dict[str, Any]
    collect: list[str] = Field(min_length=1)


class Composition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    always_enforce: list[str] = Field(default_factory=list)
    conditional: list[ConditionalEnforce] = Field(default_factory=list)
    modules: Modules
    evidence_always: list[str] = Field(default_factory=list)
    evidence_conditional: list[ConditionalCollect] = Field(default_factory=list)


class IntentDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: IntentType
    description: str = Field(min_length=1)
    parameter_schema: dict[str, Any]
    composition: Composition


# ---------------------------------------------------------------------------
# Top-level Pack
# ---------------------------------------------------------------------------


class Pack(BaseModel):
    """A loaded, validated standards pack.

    All five layers are keyed by their canonical ``id`` field, not by
    filename. Cross-references (rule → control, module → rule, etc.)
    have already been checked by :func:`load_pack`.
    """

    model_config = ConfigDict(extra="forbid")

    manifest: PackManifest
    controls: dict[str, Control]
    rules: dict[str, Rule]
    modules: dict[str, ModuleDefinition]
    evidence: dict[str, EvidenceDefinition]
    intents: dict[str, IntentDefinition]


def compute_pack_manifest_hash(pack: Pack) -> str:
    """Manifest-only digest for quick in-memory comparisons.

    This is **not** the canonical pack hash. The spec hash (design doc §6.9)
    is the sha256 of the deterministic tarball and is produced by
    :func:`alz_schemas.distribution.build_pack_tarball` /
    :func:`alz_schemas.distribution.compute_pack_tarball_hash`.
    """
    canonical = canonicalize(pack.manifest.model_dump(mode="json"))
    digest = hashlib.sha256(canonical).hexdigest()
    return f"sha256:{digest}"


# ---------------------------------------------------------------------------
# Loader
# ---------------------------------------------------------------------------


class PackLoadError(Exception):
    """Raised when a pack directory fails to load."""


def _load_yaml_file(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    if not isinstance(data, dict):
        raise PackLoadError(f"{path}: expected a YAML mapping at top level.")
    return data


def _glob_layer(pack_dir: Path, layer: str) -> list[Path]:
    layer_dir = pack_dir / layer
    if not layer_dir.is_dir():
        return []
    return sorted(p for p in layer_dir.glob("*.yaml") if p.is_file())


def load_pack(pack_dir: Path) -> Pack:
    """Load and validate a pack directory.

    Performs two passes:

    1. **Structural:** each file is validated against its layer schema
       (via Pydantic — which enforces the same constraints as the JSON
       Schema, re-validated by ``validate_pack_*`` entry points in
       :mod:`alz_schemas.validation`).
    2. **Cross-reference integrity:** every ``satisfies_controls``,
       ``implements_rules``, ``produced_by_modules``, and composition
       reference must resolve to an id that exists in the pack.

    Raises :class:`PackLoadError` on any failure.
    """
    pack_dir = Path(pack_dir)
    if not pack_dir.is_dir():
        raise PackLoadError(f"Pack directory not found: {pack_dir}")

    # Local import to avoid module-load cycle with validation.py.
    from alz_schemas.validation import (
        SchemaValidationError,
        validate_pack_control,
        validate_pack_evidence,
        validate_pack_intent,
        validate_pack_manifest,
        validate_pack_module,
        validate_pack_rule,
    )

    manifest_path = pack_dir / "pack.yaml"
    if not manifest_path.is_file():
        raise PackLoadError(f"Missing manifest: {manifest_path}")

    try:
        manifest = validate_pack_manifest(_load_yaml_file(manifest_path))
    except SchemaValidationError as exc:
        raise PackLoadError(f"pack.yaml: {exc}") from exc

    controls = _load_layer(
        _glob_layer(pack_dir, "controls"), validate_pack_control, "control"
    )
    rules = _load_layer(_glob_layer(pack_dir, "rules"), validate_pack_rule, "rule")
    modules = _load_layer(
        _glob_layer(pack_dir, "modules"), validate_pack_module, "module"
    )
    evidence = _load_layer(
        _glob_layer(pack_dir, "evidence"), validate_pack_evidence, "evidence"
    )
    intents = _load_layer(
        _glob_layer(pack_dir, "intents"), validate_pack_intent, "intent"
    )

    pack = Pack(
        manifest=manifest,
        controls=controls,
        rules=rules,
        modules=modules,
        evidence=evidence,
        intents=intents,
    )
    _check_cross_references(pack)
    return pack


def _load_layer(paths, validator, label: str) -> dict[str, Any]:
    # Local import keeps the symbol clean at module scope.
    from alz_schemas.validation import SchemaValidationError

    out: dict[str, Any] = {}
    for p in paths:
        try:
            obj = validator(_load_yaml_file(p))
        except SchemaValidationError as exc:
            raise PackLoadError(f"{p}: {exc}") from exc
        if obj.id in out:
            raise PackLoadError(
                f"{p}: duplicate {label} id {obj.id!r} "
                f"(already defined in an earlier file)."
            )
        out[obj.id] = obj
    return out


def _check_cross_references(pack: Pack) -> None:
    # Rules → controls
    for rule_id, rule in pack.rules.items():
        for ctrl_id in rule.satisfies_controls:
            if ctrl_id not in pack.controls:
                raise PackLoadError(
                    f"rule {rule_id!r}: satisfies_controls references unknown "
                    f"control {ctrl_id!r}."
                )

    # Modules → rules
    for mod_id, module in pack.modules.items():
        for rule_id in module.implements_rules:
            if rule_id not in pack.rules:
                raise PackLoadError(
                    f"module {mod_id!r}: implements_rules references unknown "
                    f"rule {rule_id!r}."
                )

    # Evidence → controls, modules
    for ev_id, ev in pack.evidence.items():
        for ctrl_id in ev.satisfies_controls:
            if ctrl_id not in pack.controls:
                raise PackLoadError(
                    f"evidence {ev_id!r}: satisfies_controls references unknown "
                    f"control {ctrl_id!r}."
                )
        for mod_id in ev.produced_by_modules:
            if mod_id not in pack.modules:
                raise PackLoadError(
                    f"evidence {ev_id!r}: produced_by_modules references unknown "
                    f"module {mod_id!r}."
                )

    # Intents → rules, modules, evidence
    for intent_id, intent in pack.intents.items():
        _check_intent_refs(intent_id, intent, pack)

    # Manifest sanity: supported_intents must all have intent definitions.
    for intent_type in pack.manifest.supported_intents:
        if intent_type.value not in pack.intents:
            raise PackLoadError(
                f"manifest.supported_intents includes {intent_type.value!r} but "
                f"no intents/{intent_type.value}.yaml is defined."
            )


def _check_intent_refs(intent_id: str, intent: IntentDefinition, pack: Pack) -> None:
    # always_enforce + conditional.enforce → rules
    for rule_id in intent.composition.always_enforce:
        if rule_id not in pack.rules:
            raise PackLoadError(
                f"intent {intent_id!r}: always_enforce references unknown "
                f"rule {rule_id!r}."
            )
    for cond in intent.composition.conditional:
        for rule_id in cond.enforce:
            if rule_id not in pack.rules:
                raise PackLoadError(
                    f"intent {intent_id!r}: conditional enforce references "
                    f"unknown rule {rule_id!r}."
                )

    # modules.primary + additional → modules
    mods = [intent.composition.modules.primary, *intent.composition.modules.additional]
    for mod_id in mods:
        if mod_id not in pack.modules:
            raise PackLoadError(
                f"intent {intent_id!r}: composition references unknown "
                f"module {mod_id!r}."
            )

    # evidence_always + evidence_conditional.collect → evidence
    for ev_id in intent.composition.evidence_always:
        if ev_id not in pack.evidence:
            raise PackLoadError(
                f"intent {intent_id!r}: evidence_always references unknown "
                f"evidence {ev_id!r}."
            )
    for cond in intent.composition.evidence_conditional:
        for ev_id in cond.collect:
            if ev_id not in pack.evidence:
                raise PackLoadError(
                    f"intent {intent_id!r}: evidence_conditional references "
                    f"unknown evidence {ev_id!r}."
                )
