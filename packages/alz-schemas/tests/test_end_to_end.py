"""End-to-end test: load a pack, sign a job referencing it, sign a plan
built from it, and validate all three against each other."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

from alz_schemas import (
    Pack,
    build_pack_tarball,
    load_pack,
    validate_job,
    validate_plan,
)

FIXTURES_PACK = Path(__file__).parent / "fixtures" / "pack"


def _pack_rule_ids(pack: Pack) -> set[str]:
    return set(pack.rules)


def _pack_evidence_ids(pack: Pack) -> set[str]:
    return set(pack.evidence)


def _pack_module_ids(pack: Pack) -> set[str]:
    return set(pack.modules)


def test_end_to_end_pack_job_plan(
    tmp_path,
    unsigned_bootstrap_job: dict[str, Any],
    unsigned_bootstrap_plan: dict[str, Any],
    sign_job_fn,
    sign_plan_fn,
    key_resolver,
) -> None:
    # 1. Load the pack and compute its canonical §6.9 tarball hash.
    pack = load_pack(FIXTURES_PACK)
    built = build_pack_tarball(FIXTURES_PACK, tmp_path / "pack.tar.gz")
    pack_hash = built.hash

    # 2. Build a job that references this pack.
    job_doc = copy.deepcopy(unsigned_bootstrap_job)
    job_doc["standards_pack"] = {
        "id": pack.manifest.id,
        "version": pack.manifest.version,
    }
    signed_job = sign_job_fn(job_doc)

    # 3. Validate the job end-to-end.
    job = validate_job(signed_job, key_resolver)
    assert job.standards_pack.id == pack.manifest.id
    assert job.standards_pack.version == pack.manifest.version

    # 4. Build a plan whose lineage points at both the job and the pack.
    plan_doc = copy.deepcopy(unsigned_bootstrap_plan)
    plan_doc["lineage"]["job_id"] = signed_job["job_id"]
    plan_doc["lineage"]["pack"] = {
        "id": pack.manifest.id,
        "version": pack.manifest.version,
        "hash": pack_hash,
    }
    # Restrict the plan's referenced rules/evidence/modules to what's in this
    # minimal pack, so the cross-check below passes.
    plan_doc["effective_policy"]["rules_enforced"] = sorted(_pack_rule_ids(pack))
    primary_intent = pack.intents["bootstrap_workload"]
    primary_module_id = primary_intent.composition.modules.primary
    primary_module = pack.modules[primary_module_id]
    plan_doc["operations"][0]["module"] = {
        "id": primary_module.id,
        "source": primary_module.module_source,
        "version": primary_module.module_version,
        "hash": primary_module.module_hash,
    }
    plan_doc["operations"][1]["rule_id"] = next(iter(_pack_rule_ids(pack)))
    plan_doc["operations"][2]["evidence_id"] = next(iter(_pack_evidence_ids(pack)))
    plan_doc["review_summary"]["evidence_to_produce"] = sorted(
        _pack_evidence_ids(pack)
    )

    signed_plan = sign_plan_fn(plan_doc, approvers=1)

    # 5. Validate the plan end-to-end.
    plan = validate_plan(signed_plan, key_resolver)

    # 6. Cross-check plan ↔ job ↔ pack.
    assert plan.lineage.job_id == job.job_id
    assert plan.lineage.pack.id == pack.manifest.id
    assert plan.lineage.pack.hash == pack_hash

    # Every rule the plan enforces must exist in the pack.
    for rule_id in plan.effective_policy.rules_enforced:
        assert rule_id in _pack_rule_ids(pack), rule_id

    # Every referenced module/rule/evidence id in operations must exist.
    for op in plan.operations:
        if op.op == "apply_terraform_module":
            assert op.module.id in _pack_module_ids(pack)
        elif op.op == "evaluate_rule":
            assert op.rule_id in _pack_rule_ids(pack)
        elif op.op == "collect_evidence":
            assert op.evidence_id in _pack_evidence_ids(pack)


def test_end_to_end_pack_supported_intents_match_job(
    unsigned_bootstrap_job: dict[str, Any],
) -> None:
    """The pack must declare support for the job's intent."""
    pack = load_pack(FIXTURES_PACK)
    intent_type = unsigned_bootstrap_job["intent_type"]
    supported = [i.value for i in pack.manifest.supported_intents]
    assert intent_type in supported
