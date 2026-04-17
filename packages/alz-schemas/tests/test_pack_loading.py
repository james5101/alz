"""Tests for pack loading, structural validation, and cross-reference integrity."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
import yaml

from alz_schemas import (
    Pack,
    PackLoadError,
    PackManifest,
    compute_pack_manifest_hash,
    load_pack,
)

FIXTURES_PACK = Path(__file__).parent / "fixtures" / "pack"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _copy_pack(dest: Path) -> Path:
    shutil.copytree(FIXTURES_PACK, dest)
    return dest


def _rewrite_yaml(path: Path, mutate) -> None:
    with path.open(encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    mutate(data)
    with path.open("w", encoding="utf-8") as fh:
        yaml.safe_dump(data, fh, sort_keys=False)


# ---------------------------------------------------------------------------
# Happy path
# ---------------------------------------------------------------------------


def test_fixture_pack_loads() -> None:
    pack = load_pack(FIXTURES_PACK)
    assert isinstance(pack, Pack)
    assert pack.manifest.id == "soc2-aws-partial"
    assert set(pack.controls) == {"CC6.1"}
    assert set(pack.rules) == {"iam-no-wildcard-actions"}
    assert set(pack.modules) == {"aws-workload-account"}
    assert set(pack.evidence) == {"iam-policy-hashes"}
    assert set(pack.intents) == {"bootstrap_workload"}


def test_pack_hash_is_deterministic() -> None:
    pack = load_pack(FIXTURES_PACK)
    first = compute_pack_manifest_hash(pack)
    second = compute_pack_manifest_hash(pack)
    assert first == second
    assert first.startswith("sha256:")
    assert len(first) == len("sha256:") + 64


def test_manifest_roundtrips_through_pydantic() -> None:
    with (FIXTURES_PACK / "pack.yaml").open(encoding="utf-8") as fh:
        raw = yaml.safe_load(fh)
    manifest = PackManifest.model_validate(raw)
    assert manifest.supported_intents[0].value == "bootstrap_workload"


# ---------------------------------------------------------------------------
# Missing / malformed manifest
# ---------------------------------------------------------------------------


def test_missing_pack_dir_raises(tmp_path: Path) -> None:
    with pytest.raises(PackLoadError, match="not found"):
        load_pack(tmp_path / "does-not-exist")


def test_missing_manifest_raises(tmp_path: Path) -> None:
    pack_dir = _copy_pack(tmp_path / "pack")
    (pack_dir / "pack.yaml").unlink()
    with pytest.raises(PackLoadError, match="Missing manifest"):
        load_pack(pack_dir)


def test_manifest_bad_schema_version_raises(tmp_path: Path) -> None:
    pack_dir = _copy_pack(tmp_path / "pack")
    _rewrite_yaml(
        pack_dir / "pack.yaml", lambda d: d.__setitem__("schema_version", "9.9.9")
    )
    with pytest.raises(PackLoadError, match="pack.yaml"):
        load_pack(pack_dir)


def test_manifest_unsupported_cloud_raises(tmp_path: Path) -> None:
    pack_dir = _copy_pack(tmp_path / "pack")
    _rewrite_yaml(
        pack_dir / "pack.yaml", lambda d: d.__setitem__("cloud_providers", ["gcp"])
    )
    with pytest.raises(PackLoadError):
        load_pack(pack_dir)


# ---------------------------------------------------------------------------
# Layer-file failures
# ---------------------------------------------------------------------------


def test_rule_with_bad_enforcement_mode_raises(tmp_path: Path) -> None:
    pack_dir = _copy_pack(tmp_path / "pack")
    rule = pack_dir / "rules" / "iam-no-wildcard-actions.yaml"
    _rewrite_yaml(rule, lambda d: d["enforcement"].__setitem__("mode", "maybe"))
    with pytest.raises(PackLoadError, match="enforcement"):
        load_pack(pack_dir)


def test_module_with_bad_hash_raises(tmp_path: Path) -> None:
    pack_dir = _copy_pack(tmp_path / "pack")
    mod = pack_dir / "modules" / "aws-workload-account.yaml"
    _rewrite_yaml(mod, lambda d: d.__setitem__("module_hash", "sha256:zzz"))
    with pytest.raises(PackLoadError):
        load_pack(pack_dir)


def test_duplicate_control_id_raises(tmp_path: Path) -> None:
    pack_dir = _copy_pack(tmp_path / "pack")
    src = pack_dir / "controls" / "cc6.1-logical-access.yaml"
    dup = pack_dir / "controls" / "cc6.1-duplicate.yaml"
    shutil.copy(src, dup)
    with pytest.raises(PackLoadError, match="duplicate control id"):
        load_pack(pack_dir)


# ---------------------------------------------------------------------------
# Cross-reference integrity
# ---------------------------------------------------------------------------


def test_rule_references_unknown_control_raises(tmp_path: Path) -> None:
    pack_dir = _copy_pack(tmp_path / "pack")
    rule = pack_dir / "rules" / "iam-no-wildcard-actions.yaml"
    _rewrite_yaml(rule, lambda d: d.__setitem__("satisfies_controls", ["CC99.9"]))
    with pytest.raises(PackLoadError, match="unknown control"):
        load_pack(pack_dir)


def test_module_references_unknown_rule_raises(tmp_path: Path) -> None:
    pack_dir = _copy_pack(tmp_path / "pack")
    mod = pack_dir / "modules" / "aws-workload-account.yaml"
    _rewrite_yaml(mod, lambda d: d.__setitem__("implements_rules", ["ghost-rule"]))
    with pytest.raises(PackLoadError, match="unknown rule"):
        load_pack(pack_dir)


def test_evidence_references_unknown_module_raises(tmp_path: Path) -> None:
    pack_dir = _copy_pack(tmp_path / "pack")
    ev = pack_dir / "evidence" / "iam-policy-hashes.yaml"
    _rewrite_yaml(ev, lambda d: d.__setitem__("produced_by_modules", ["ghost-module"]))
    with pytest.raises(PackLoadError, match="unknown module"):
        load_pack(pack_dir)


def test_intent_references_unknown_rule_raises(tmp_path: Path) -> None:
    pack_dir = _copy_pack(tmp_path / "pack")
    intent = pack_dir / "intents" / "bootstrap_workload.yaml"
    _rewrite_yaml(
        intent,
        lambda d: d["composition"].__setitem__("always_enforce", ["ghost-rule"]),
    )
    with pytest.raises(PackLoadError, match="unknown rule"):
        load_pack(pack_dir)


def test_intent_references_unknown_evidence_raises(tmp_path: Path) -> None:
    pack_dir = _copy_pack(tmp_path / "pack")
    intent = pack_dir / "intents" / "bootstrap_workload.yaml"
    _rewrite_yaml(
        intent,
        lambda d: d["composition"].__setitem__("evidence_always", ["ghost-evidence"]),
    )
    with pytest.raises(PackLoadError, match="unknown evidence"):
        load_pack(pack_dir)


def test_manifest_supported_intent_without_definition_raises(tmp_path: Path) -> None:
    pack_dir = _copy_pack(tmp_path / "pack")
    # Remove the only intent file — manifest still lists bootstrap_workload.
    (pack_dir / "intents" / "bootstrap_workload.yaml").unlink()
    with pytest.raises(PackLoadError, match="supported_intents"):
        load_pack(pack_dir)
