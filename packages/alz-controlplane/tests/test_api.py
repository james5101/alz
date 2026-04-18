"""Control-plane API tests: submit, pull, plan upload, status."""

from __future__ import annotations

import base64
import copy
from typing import Any

from fastapi import status


# ---------------------------------------------------------------------------
# POST /v1/jobs
# ---------------------------------------------------------------------------


def test_submit_signed_job_returns_201(client, fresh_signed_job) -> None:
    job = fresh_signed_job()
    r = client.post("/v1/jobs", json=job)
    assert r.status_code == status.HTTP_201_CREATED, r.text
    body = r.json()
    assert body["job_id"] == job["job_id"]
    assert body["state"] == "submitted"


def test_submit_duplicate_job_returns_409(client, fresh_signed_job) -> None:
    job = fresh_signed_job()
    client.post("/v1/jobs", json=job).raise_for_status()
    r = client.post("/v1/jobs", json=job)
    assert r.status_code == status.HTTP_409_CONFLICT


def test_submit_malformed_json_returns_400(client) -> None:
    r = client.post(
        "/v1/jobs", content=b"{not-json", headers={"Content-Type": "application/json"}
    )
    assert r.status_code == status.HTTP_400_BAD_REQUEST


def test_submit_missing_required_field_returns_422(
    client, fresh_signed_job
) -> None:
    job = fresh_signed_job()
    del job["intent_type"]
    r = client.post("/v1/jobs", json=job)
    # The schema validator should catch it before signature check.
    assert r.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY


def test_submit_tampered_signature_returns_401(
    client, fresh_signed_job
) -> None:
    job = fresh_signed_job()
    # Tamper with a signed field after signing — signature must fail.
    job["parameters"]["workload_name"] = "tampered"
    r = client.post("/v1/jobs", json=job)
    assert r.status_code == status.HTTP_401_UNAUTHORIZED


def test_submit_unknown_key_id_returns_401(client, fresh_signed_job) -> None:
    job = fresh_signed_job()
    job["signature"]["key_id"] = "unregistered-key"
    r = client.post("/v1/jobs", json=job)
    assert r.status_code == status.HTTP_401_UNAUTHORIZED


def test_submit_array_body_returns_400(client) -> None:
    r = client.post("/v1/jobs", json=[1, 2, 3])
    assert r.status_code == status.HTTP_400_BAD_REQUEST


# ---------------------------------------------------------------------------
# GET /v1/jobs/{id}
# ---------------------------------------------------------------------------


def test_get_job_returns_record(client, fresh_signed_job) -> None:
    job = fresh_signed_job()
    client.post("/v1/jobs", json=job).raise_for_status()
    r = client.get(f"/v1/jobs/{job['job_id']}")
    assert r.status_code == status.HTTP_200_OK
    body = r.json()
    assert body["job_id"] == job["job_id"]
    assert body["state"] == "submitted"
    assert body["plan"] is None
    assert body["job"]["intent_type"] == "bootstrap_workload"


def test_get_unknown_job_returns_404(client) -> None:
    r = client.get("/v1/jobs/01HXXXXNOPE")
    assert r.status_code == status.HTTP_404_NOT_FOUND


# ---------------------------------------------------------------------------
# GET /v1/jobs/next
# ---------------------------------------------------------------------------


def test_lease_next_when_empty_returns_204(client) -> None:
    r = client.get("/v1/jobs/next", params={"runner_id": "runner-a"})
    assert r.status_code == status.HTTP_204_NO_CONTENT


def test_lease_next_returns_oldest_and_leases_it(client, fresh_signed_job) -> None:
    a = fresh_signed_job()
    client.post("/v1/jobs", json=a).raise_for_status()
    b = fresh_signed_job()
    client.post("/v1/jobs", json=b).raise_for_status()

    r1 = client.get("/v1/jobs/next", params={"runner_id": "runner-a"})
    assert r1.status_code == status.HTTP_200_OK
    assert r1.json()["job_id"] == a["job_id"]
    assert r1.json()["state"] == "leased"
    assert r1.json()["leased_by"] == "runner-a"

    # Getter should reflect the lease.
    status_resp = client.get(f"/v1/jobs/{a['job_id']}").json()
    assert status_resp["state"] == "leased"
    assert status_resp["leased_by"] == "runner-a"

    # A second poll returns the next unleased job.
    r2 = client.get("/v1/jobs/next", params={"runner_id": "runner-b"})
    assert r2.status_code == status.HTTP_200_OK
    assert r2.json()["job_id"] == b["job_id"]

    # Queue drained.
    r3 = client.get("/v1/jobs/next", params={"runner_id": "runner-c"})
    assert r3.status_code == status.HTTP_204_NO_CONTENT


def test_lease_next_rejects_blank_runner_id(client) -> None:
    r = client.get("/v1/jobs/next", params={"runner_id": "   "})
    assert r.status_code == status.HTTP_400_BAD_REQUEST


# ---------------------------------------------------------------------------
# POST /v1/jobs/{id}/plan
# ---------------------------------------------------------------------------


def _submit_and_lease(client, job: dict[str, Any]) -> None:
    client.post("/v1/jobs", json=job).raise_for_status()
    r = client.get("/v1/jobs/next", params={"runner_id": "runner-a"})
    r.raise_for_status()


def test_upload_plan_on_leased_job_returns_202(
    client, fresh_signed_job, fresh_signed_plan
) -> None:
    job = fresh_signed_job()
    _submit_and_lease(client, job)
    plan = fresh_signed_plan(job_id=job["job_id"])
    r = client.post(f"/v1/jobs/{job['job_id']}/plan", json=plan)
    assert r.status_code == status.HTTP_202_ACCEPTED, r.text
    assert r.json()["state"] == "awaiting_approval"


def test_upload_plan_without_leasing_returns_409(
    client, fresh_signed_job, fresh_signed_plan
) -> None:
    job = fresh_signed_job()
    client.post("/v1/jobs", json=job).raise_for_status()
    plan = fresh_signed_plan(job_id=job["job_id"])
    r = client.post(f"/v1/jobs/{job['job_id']}/plan", json=plan)
    assert r.status_code == status.HTTP_409_CONFLICT


def test_upload_plan_for_unknown_job_returns_404(
    client, fresh_signed_plan
) -> None:
    plan = fresh_signed_plan(job_id="01HXXXXGHSTJAB000000000000")
    r = client.post("/v1/jobs/01HXXXXGHSTJAB000000000000/plan", json=plan)
    assert r.status_code == status.HTTP_404_NOT_FOUND


def test_upload_plan_with_mismatched_lineage_returns_422(
    client, fresh_signed_job, fresh_signed_plan
) -> None:
    job = fresh_signed_job()
    _submit_and_lease(client, job)
    # Sign a plan whose lineage points at a different job_id.
    plan = fresh_signed_plan(job_id="01HXXXXWRNGJBXXXXXXXXXXXXX")
    r = client.post(f"/v1/jobs/{job['job_id']}/plan", json=plan)
    assert r.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY


def test_upload_plan_with_bad_signature_returns_401(
    client, fresh_signed_job, fresh_signed_plan
) -> None:
    job = fresh_signed_job()
    _submit_and_lease(client, job)
    plan = fresh_signed_plan(job_id=job["job_id"])
    tampered = copy.deepcopy(plan)
    tampered["operations"][0]["inputs"]["workload_name"] = "after-signing"
    r = client.post(f"/v1/jobs/{job['job_id']}/plan", json=tampered)
    assert r.status_code == status.HTTP_401_UNAUTHORIZED


# ---------------------------------------------------------------------------
# POST /v1/jobs/{id}/approvals
# ---------------------------------------------------------------------------


def _submit_lease_and_plan(
    client, job: dict[str, Any], plan: dict[str, Any]
) -> None:
    client.post("/v1/jobs", json=job).raise_for_status()
    client.get("/v1/jobs/next", params={"runner_id": "runner-a"}).raise_for_status()
    client.post(f"/v1/jobs/{job['job_id']}/plan", json=plan).raise_for_status()


def test_approve_transitions_to_approved(
    client, fresh_signed_job, fresh_signed_plan, approver_signature
) -> None:
    job = fresh_signed_job()
    plan = fresh_signed_plan(job_id=job["job_id"])
    _submit_lease_and_plan(client, job, plan)

    r = client.post(
        f"/v1/jobs/{job['job_id']}/approvals", json=approver_signature(plan)
    )
    assert r.status_code == status.HTTP_202_ACCEPTED, r.text
    body = r.json()
    assert body["state"] == "approved"
    assert body["approvers_count"] == 1

    # The approver signature is persisted on the plan.
    final = client.get(f"/v1/jobs/{job['job_id']}").json()
    assert final["state"] == "approved"
    assert len(final["plan"]["signatures"]["approvers"]) == 1


def test_approve_unknown_job_returns_404(client, approver_signature) -> None:
    r = client.post(
        "/v1/jobs/01HXXXXGHSTJAB000000000000/approvals",
        json=approver_signature({"plan_id": "nope"}),
    )
    assert r.status_code == status.HTTP_404_NOT_FOUND


def test_approve_job_in_wrong_state_returns_409(
    client, fresh_signed_job, approver_signature
) -> None:
    job = fresh_signed_job()
    client.post("/v1/jobs", json=job).raise_for_status()
    # Job is SUBMITTED, not awaiting_approval.
    r = client.post(
        f"/v1/jobs/{job['job_id']}/approvals",
        json=approver_signature({"plan_id": "x"}),
    )
    assert r.status_code == status.HTTP_409_CONFLICT


def test_approve_with_unknown_key_returns_401(
    client, fresh_signed_job, fresh_signed_plan, approver_signature
) -> None:
    job = fresh_signed_job()
    plan = fresh_signed_plan(job_id=job["job_id"])
    _submit_lease_and_plan(client, job, plan)

    approval = approver_signature(plan, key_id="unregistered-key")
    r = client.post(f"/v1/jobs/{job['job_id']}/approvals", json=approval)
    assert r.status_code == status.HTTP_401_UNAUTHORIZED


def test_approve_with_bad_signature_returns_401(
    client, fresh_signed_job, fresh_signed_plan, approver_signature
) -> None:
    job = fresh_signed_job()
    plan = fresh_signed_plan(job_id=job["job_id"])
    _submit_lease_and_plan(client, job, plan)

    approval = approver_signature(plan)
    # Flip a byte in the signature value.
    bad = bytearray(base64.b64decode(approval["value"]))
    bad[0] ^= 0x01
    approval["value"] = base64.b64encode(bytes(bad)).decode("ascii")
    r = client.post(f"/v1/jobs/{job['job_id']}/approvals", json=approval)
    assert r.status_code == status.HTTP_401_UNAUTHORIZED


def test_approve_with_malformed_base64_returns_401(
    client, fresh_signed_job, fresh_signed_plan, approver_signature
) -> None:
    job = fresh_signed_job()
    plan = fresh_signed_plan(job_id=job["job_id"])
    _submit_lease_and_plan(client, job, plan)

    approval = approver_signature(plan)
    approval["value"] = "!!!not-base64!!!"
    r = client.post(f"/v1/jobs/{job['job_id']}/approvals", json=approval)
    assert r.status_code == status.HTTP_401_UNAUTHORIZED


def test_approve_missing_field_returns_422(
    client, fresh_signed_job, fresh_signed_plan, approver_signature
) -> None:
    job = fresh_signed_job()
    plan = fresh_signed_plan(job_id=job["job_id"])
    _submit_lease_and_plan(client, job, plan)

    approval = approver_signature(plan)
    del approval["approved_at"]
    r = client.post(f"/v1/jobs/{job['job_id']}/approvals", json=approval)
    assert r.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY


def test_approve_duplicate_approver_after_first_is_409(
    client, fresh_signed_job, fresh_signed_plan, approver_signature
) -> None:
    """A second approval from the same key is rejected.

    Also checks the state-guard side: after the first approval the job
    moves to 'approved', so a second attempt also hits the wrong-state
    check — both failures converge on 409.
    """
    job = fresh_signed_job()
    plan = fresh_signed_plan(job_id=job["job_id"])
    _submit_lease_and_plan(client, job, plan)

    first = client.post(
        f"/v1/jobs/{job['job_id']}/approvals", json=approver_signature(plan)
    )
    assert first.status_code == status.HTTP_202_ACCEPTED

    second = client.post(
        f"/v1/jobs/{job['job_id']}/approvals", json=approver_signature(plan)
    )
    assert second.status_code == status.HTTP_409_CONFLICT


# ---------------------------------------------------------------------------
# GET /v1/jobs/next?stage=execute  +  POST /v1/jobs/{id}/execution
# ---------------------------------------------------------------------------

_EXEC_RESULT_OK = {
    "status": "success",
    "runner_id": "runner-a",
    "completed_at": "2026-04-17T12:00:00Z",
    "operation_results": [{"op_id": "op-bootstrap-01", "status": "success"}],
}

_EXEC_RESULT_FAIL = {
    "status": "failure",
    "runner_id": "runner-a",
    "completed_at": "2026-04-17T12:00:00Z",
    "operation_results": [{"op_id": "op-bootstrap-01", "status": "failure"}],
    "failure_reason": "terraform plan failed",
}


def _drive_to_approved(client, job, plan, approver_sig_fn) -> None:
    """Helper: submit → lease → plan → approve."""
    _submit_lease_and_plan(client, job, plan)
    client.post(
        f"/v1/jobs/{job['job_id']}/approvals", json=approver_sig_fn(plan)
    ).raise_for_status()


def test_lease_execute_when_empty_returns_204(client) -> None:
    r = client.get("/v1/jobs/next", params={"runner_id": "runner-a", "stage": "execute"})
    assert r.status_code == status.HTTP_204_NO_CONTENT


def test_lease_execute_picks_approved_job(
    client, fresh_signed_job, fresh_signed_plan, approver_signature
) -> None:
    job = fresh_signed_job()
    plan = fresh_signed_plan(job_id=job["job_id"])
    _drive_to_approved(client, job, plan, approver_signature)

    r = client.get("/v1/jobs/next", params={"runner_id": "runner-b", "stage": "execute"})
    assert r.status_code == status.HTTP_200_OK
    body = r.json()
    assert body["job_id"] == job["job_id"]
    assert body["state"] == "executing"
    assert body["leased_by"] == "runner-b"
    assert body["plan"] is not None


def test_lease_execute_does_not_pick_submitted_job(
    client, fresh_signed_job
) -> None:
    job = fresh_signed_job()
    client.post("/v1/jobs", json=job).raise_for_status()

    r = client.get("/v1/jobs/next", params={"runner_id": "runner-a", "stage": "execute"})
    assert r.status_code == status.HTTP_204_NO_CONTENT


def test_lease_next_invalid_stage_returns_400(client) -> None:
    r = client.get("/v1/jobs/next", params={"runner_id": "runner-a", "stage": "bad"})
    assert r.status_code == status.HTTP_400_BAD_REQUEST


def test_upload_execution_success_transitions_to_attesting(
    client, fresh_signed_job, fresh_signed_plan, approver_signature
) -> None:
    job = fresh_signed_job()
    plan = fresh_signed_plan(job_id=job["job_id"])
    _drive_to_approved(client, job, plan, approver_signature)
    client.get("/v1/jobs/next", params={"runner_id": "runner-a", "stage": "execute"}).raise_for_status()

    r = client.post(f"/v1/jobs/{job['job_id']}/execution", json=_EXEC_RESULT_OK)
    assert r.status_code == status.HTTP_202_ACCEPTED, r.text
    assert r.json()["state"] == "attesting"

    final = client.get(f"/v1/jobs/{job['job_id']}").json()
    assert final["state"] == "attesting"
    assert final["execution_result"]["status"] == "success"


def test_upload_execution_failure_transitions_to_failed(
    client, fresh_signed_job, fresh_signed_plan, approver_signature
) -> None:
    job = fresh_signed_job()
    plan = fresh_signed_plan(job_id=job["job_id"])
    _drive_to_approved(client, job, plan, approver_signature)
    client.get("/v1/jobs/next", params={"runner_id": "runner-a", "stage": "execute"}).raise_for_status()

    r = client.post(f"/v1/jobs/{job['job_id']}/execution", json=_EXEC_RESULT_FAIL)
    assert r.status_code == status.HTTP_202_ACCEPTED, r.text
    assert r.json()["state"] == "failed"


def test_upload_execution_wrong_runner_returns_403(
    client, fresh_signed_job, fresh_signed_plan, approver_signature
) -> None:
    job = fresh_signed_job()
    plan = fresh_signed_plan(job_id=job["job_id"])
    _drive_to_approved(client, job, plan, approver_signature)
    client.get("/v1/jobs/next", params={"runner_id": "runner-a", "stage": "execute"}).raise_for_status()

    result = {**_EXEC_RESULT_OK, "runner_id": "runner-imposter"}
    r = client.post(f"/v1/jobs/{job['job_id']}/execution", json=result)
    assert r.status_code == status.HTTP_403_FORBIDDEN


def test_upload_execution_wrong_state_returns_409(
    client, fresh_signed_job
) -> None:
    job = fresh_signed_job()
    client.post("/v1/jobs", json=job).raise_for_status()

    r = client.post(f"/v1/jobs/{job['job_id']}/execution", json=_EXEC_RESULT_OK)
    assert r.status_code == status.HTTP_409_CONFLICT


def test_upload_execution_unknown_job_returns_404(client) -> None:
    r = client.post(
        "/v1/jobs/01HXXXXGHSTJAB000000000000/execution", json=_EXEC_RESULT_OK
    )
    assert r.status_code == status.HTTP_404_NOT_FOUND


def test_upload_execution_missing_field_returns_422(
    client, fresh_signed_job, fresh_signed_plan, approver_signature
) -> None:
    job = fresh_signed_job()
    plan = fresh_signed_plan(job_id=job["job_id"])
    _drive_to_approved(client, job, plan, approver_signature)
    client.get("/v1/jobs/next", params={"runner_id": "runner-a", "stage": "execute"}).raise_for_status()

    result = {**_EXEC_RESULT_OK}
    del result["completed_at"]
    r = client.post(f"/v1/jobs/{job['job_id']}/execution", json=result)
    assert r.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY


# ---------------------------------------------------------------------------
# POST /v1/jobs/{id}/evidence
# ---------------------------------------------------------------------------


REQUIRED_EVIDENCE_IDS = [
    "resource_inventory",
    "iam_policy_hashes",
    "encryption_at_rest_verified",
    "vpc_flow_logs_enabled",
    "cloudtrail_enabled_and_immutable",
    "backup_policy_attached",
]


def _drive_to_attesting(
    client, fresh_signed_job, fresh_signed_plan, approver_signature, runner_id: str
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Helper: submit → lease → plan → approve → execute-lease → execute-result.

    Returns (job, plan) after the job has reached the ATTESTING state.
    """
    job = fresh_signed_job()
    plan = fresh_signed_plan(job_id=job["job_id"])
    _drive_to_approved(client, job, plan, approver_signature)
    client.get(
        "/v1/jobs/next", params={"runner_id": runner_id, "stage": "execute"}
    ).raise_for_status()
    client.post(
        f"/v1/jobs/{job['job_id']}/execution",
        json={
            "status": "success",
            "runner_id": runner_id,
            "completed_at": "2026-04-17T13:00:00Z",
            "operation_results": [{"op_id": "op-bootstrap-01", "status": "success"}],
        },
    ).raise_for_status()
    return job, plan


def test_upload_evidence_partial_stays_attesting(
    client,
    fresh_signed_job,
    fresh_signed_plan,
    approver_signature,
    fresh_signed_evidence,
) -> None:
    job, plan = _drive_to_attesting(
        client, fresh_signed_job, fresh_signed_plan, approver_signature, "runner-a"
    )

    artifact = fresh_signed_evidence(
        job_id=job["job_id"],
        plan_id=plan["plan_id"],
        evidence_id="iam_policy_hashes",
    )
    r = client.post(f"/v1/jobs/{job['job_id']}/evidence", json=artifact)
    assert r.status_code == status.HTTP_202_ACCEPTED, r.text
    body = r.json()
    assert body["state"] == "attesting"
    assert body["collected"] == ["iam_policy_hashes"]
    assert set(body["outstanding"]) == set(REQUIRED_EVIDENCE_IDS) - {
        "iam_policy_hashes"
    }


def test_upload_full_evidence_set_transitions_to_complete(
    client,
    fresh_signed_job,
    fresh_signed_plan,
    approver_signature,
    fresh_signed_evidence,
) -> None:
    job, plan = _drive_to_attesting(
        client, fresh_signed_job, fresh_signed_plan, approver_signature, "runner-a"
    )

    for idx, eid in enumerate(REQUIRED_EVIDENCE_IDS):
        artifact = fresh_signed_evidence(
            job_id=job["job_id"], plan_id=plan["plan_id"], evidence_id=eid
        )
        r = client.post(f"/v1/jobs/{job['job_id']}/evidence", json=artifact)
        assert r.status_code == status.HTTP_202_ACCEPTED, r.text
        if idx < len(REQUIRED_EVIDENCE_IDS) - 1:
            assert r.json()["state"] == "attesting"
        else:
            assert r.json()["state"] == "complete"
            assert r.json()["outstanding"] == []

    final = client.get(f"/v1/jobs/{job['job_id']}").json()
    assert final["state"] == "complete"
    assert len(final["evidence_artifacts"]) == len(REQUIRED_EVIDENCE_IDS)


def test_upload_evidence_not_in_requirements_returns_422(
    client,
    fresh_signed_job,
    fresh_signed_plan,
    approver_signature,
    fresh_signed_evidence,
) -> None:
    job, plan = _drive_to_attesting(
        client, fresh_signed_job, fresh_signed_plan, approver_signature, "runner-a"
    )

    artifact = fresh_signed_evidence(
        job_id=job["job_id"],
        plan_id=plan["plan_id"],
        evidence_id="not_required",
    )
    r = client.post(f"/v1/jobs/{job['job_id']}/evidence", json=artifact)
    assert r.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY


def test_upload_evidence_duplicate_returns_409(
    client,
    fresh_signed_job,
    fresh_signed_plan,
    approver_signature,
    fresh_signed_evidence,
) -> None:
    job, plan = _drive_to_attesting(
        client, fresh_signed_job, fresh_signed_plan, approver_signature, "runner-a"
    )

    def _artifact() -> dict[str, Any]:
        return fresh_signed_evidence(
            job_id=job["job_id"],
            plan_id=plan["plan_id"],
            evidence_id="iam_policy_hashes",
        )

    first = client.post(f"/v1/jobs/{job['job_id']}/evidence", json=_artifact())
    assert first.status_code == status.HTTP_202_ACCEPTED
    second = client.post(f"/v1/jobs/{job['job_id']}/evidence", json=_artifact())
    assert second.status_code == status.HTTP_409_CONFLICT


def test_upload_evidence_wrong_runner_returns_403(
    client,
    fresh_signed_job,
    fresh_signed_plan,
    approver_signature,
    fresh_signed_evidence,
) -> None:
    job, plan = _drive_to_attesting(
        client, fresh_signed_job, fresh_signed_plan, approver_signature, "runner-a"
    )

    artifact = fresh_signed_evidence(
        job_id=job["job_id"],
        plan_id=plan["plan_id"],
        evidence_id="iam_policy_hashes",
        runner_id="runner-imposter",
    )
    r = client.post(f"/v1/jobs/{job['job_id']}/evidence", json=artifact)
    assert r.status_code == status.HTTP_403_FORBIDDEN


def test_upload_evidence_wrong_state_returns_409(
    client, fresh_signed_job, fresh_signed_evidence
) -> None:
    job = fresh_signed_job()
    client.post("/v1/jobs", json=job).raise_for_status()

    artifact = fresh_signed_evidence(
        job_id=job["job_id"],
        plan_id="01HF8K2P3RQ5M7XZW4V8B6DQ9K",
        evidence_id="iam_policy_hashes",
    )
    r = client.post(f"/v1/jobs/{job['job_id']}/evidence", json=artifact)
    # Job is SUBMITTED; evidence requires ATTESTING. 409.
    assert r.status_code == status.HTTP_409_CONFLICT


def test_upload_evidence_mismatched_job_id_returns_422(
    client,
    fresh_signed_job,
    fresh_signed_plan,
    approver_signature,
    fresh_signed_evidence,
) -> None:
    job, plan = _drive_to_attesting(
        client, fresh_signed_job, fresh_signed_plan, approver_signature, "runner-a"
    )

    artifact = fresh_signed_evidence(
        job_id="01HXXXXWRNGJBXXXXXXXXXXXXX",
        plan_id=plan["plan_id"],
        evidence_id="iam_policy_hashes",
    )
    r = client.post(f"/v1/jobs/{job['job_id']}/evidence", json=artifact)
    assert r.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY


def test_upload_evidence_mismatched_plan_id_returns_422(
    client,
    fresh_signed_job,
    fresh_signed_plan,
    approver_signature,
    fresh_signed_evidence,
) -> None:
    job, plan = _drive_to_attesting(
        client, fresh_signed_job, fresh_signed_plan, approver_signature, "runner-a"
    )

    artifact = fresh_signed_evidence(
        job_id=job["job_id"],
        plan_id="01HXXXXWRNGPLNXXXXXXXXXXXX",
        evidence_id="iam_policy_hashes",
    )
    r = client.post(f"/v1/jobs/{job['job_id']}/evidence", json=artifact)
    assert r.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY


def test_upload_evidence_bad_signature_returns_401(
    client,
    fresh_signed_job,
    fresh_signed_plan,
    approver_signature,
    fresh_signed_evidence,
) -> None:
    job, plan = _drive_to_attesting(
        client, fresh_signed_job, fresh_signed_plan, approver_signature, "runner-a"
    )

    artifact = fresh_signed_evidence(
        job_id=job["job_id"],
        plan_id=plan["plan_id"],
        evidence_id="iam_policy_hashes",
    )
    tampered = copy.deepcopy(artifact)
    tampered["payload"] = {"mutated": "after-sign"}
    r = client.post(f"/v1/jobs/{job['job_id']}/evidence", json=tampered)
    assert r.status_code == status.HTTP_401_UNAUTHORIZED


def test_upload_evidence_unknown_job_returns_404(
    client, fresh_signed_evidence
) -> None:
    artifact = fresh_signed_evidence(
        job_id="01HXXXXGHSTJAB000000000000",
        plan_id="01HF8K2P3RQ5M7XZW4V8B6DQ9K",
        evidence_id="iam_policy_hashes",
    )
    r = client.post(
        "/v1/jobs/01HXXXXGHSTJAB000000000000/evidence", json=artifact
    )
    assert r.status_code == status.HTTP_404_NOT_FOUND


# ---------------------------------------------------------------------------
# End-to-end flow
# ---------------------------------------------------------------------------


def test_end_to_end_submit_through_complete(
    client,
    fresh_signed_job,
    fresh_signed_plan,
    approver_signature,
    fresh_signed_evidence,
) -> None:
    # 1. Submit.
    job = fresh_signed_job()
    assert client.post("/v1/jobs", json=job).status_code == status.HTTP_201_CREATED

    # 2. Interpret.
    client.get(
        "/v1/jobs/next", params={"runner_id": "runner-prod-01"}
    ).raise_for_status()
    plan = fresh_signed_plan(job_id=job["job_id"])
    client.post(f"/v1/jobs/{job['job_id']}/plan", json=plan).raise_for_status()

    # 3. Approve.
    client.post(
        f"/v1/jobs/{job['job_id']}/approvals", json=approver_signature(plan)
    ).raise_for_status()

    # 4. Execute.
    client.get(
        "/v1/jobs/next",
        params={"runner_id": "runner-prod-01", "stage": "execute"},
    ).raise_for_status()
    client.post(
        f"/v1/jobs/{job['job_id']}/execution",
        json={
            "status": "success",
            "runner_id": "runner-prod-01",
            "completed_at": "2026-04-17T13:00:00Z",
            "operation_results": [
                {"op_id": "op-bootstrap-01", "status": "success"}
            ],
        },
    ).raise_for_status()

    # 5. Attest: upload every required artifact. Last one flips to COMPLETE.
    for eid in REQUIRED_EVIDENCE_IDS:
        artifact = fresh_signed_evidence(
            job_id=job["job_id"],
            plan_id=plan["plan_id"],
            evidence_id=eid,
            runner_id="runner-prod-01",
        )
        client.post(
            f"/v1/jobs/{job['job_id']}/evidence", json=artifact
        ).raise_for_status()

    final = client.get(f"/v1/jobs/{job['job_id']}").json()
    assert final["state"] == "complete"
    assert final["plan"]["plan_id"] == plan["plan_id"]
    assert final["execution_result"]["status"] == "success"
    assert len(final["evidence_artifacts"]) == len(REQUIRED_EVIDENCE_IDS)


def test_end_to_end_submit_through_attesting(
    client, fresh_signed_job, fresh_signed_plan, approver_signature
) -> None:
    # 1. Submit.
    job = fresh_signed_job()
    assert client.post("/v1/jobs", json=job).status_code == status.HTTP_201_CREATED

    # 2. Interpret: runner leases and uploads a plan.
    poll = client.get("/v1/jobs/next", params={"runner_id": "runner-prod-01"})
    assert poll.status_code == status.HTTP_200_OK
    assert poll.json()["state"] == "leased"
    plan = fresh_signed_plan(job_id=job["job_id"])
    assert (
        client.post(f"/v1/jobs/{job['job_id']}/plan", json=plan).status_code
        == status.HTTP_202_ACCEPTED
    )

    # 3. Approve.
    assert (
        client.post(
            f"/v1/jobs/{job['job_id']}/approvals", json=approver_signature(plan)
        ).status_code
        == status.HTTP_202_ACCEPTED
    )

    # 4. Execute: runner leases and reports success.
    exec_poll = client.get(
        "/v1/jobs/next", params={"runner_id": "runner-prod-01", "stage": "execute"}
    )
    assert exec_poll.status_code == status.HTTP_200_OK
    assert exec_poll.json()["state"] == "executing"

    exec_result = {
        "status": "success",
        "runner_id": "runner-prod-01",
        "completed_at": "2026-04-17T13:00:00Z",
        "operation_results": [{"op_id": "op-bootstrap-01", "status": "success"}],
    }
    exec_upload = client.post(f"/v1/jobs/{job['job_id']}/execution", json=exec_result)
    assert exec_upload.status_code == status.HTTP_202_ACCEPTED
    assert exec_upload.json()["state"] == "attesting"

    # 5. Final status check.
    final = client.get(f"/v1/jobs/{job['job_id']}").json()
    assert final["state"] == "attesting"
    assert final["plan"]["plan_id"] == plan["plan_id"]
    assert final["execution_result"]["status"] == "success"
