"""Control-plane API tests: submit, pull, plan upload, status."""

from __future__ import annotations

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
# End-to-end flow
# ---------------------------------------------------------------------------


def test_end_to_end_submit_poll_upload_status(
    client, fresh_signed_job, fresh_signed_plan
) -> None:
    # 1. Submit.
    job = fresh_signed_job()
    post = client.post("/v1/jobs", json=job)
    assert post.status_code == status.HTTP_201_CREATED

    # 2. Runner polls and leases it.
    poll = client.get("/v1/jobs/next", params={"runner_id": "runner-prod-01"})
    assert poll.status_code == status.HTTP_200_OK
    leased = poll.json()
    assert leased["job_id"] == job["job_id"]
    assert leased["state"] == "leased"

    # 3. Runner builds + signs a plan that lineages back to the job.
    plan = fresh_signed_plan(job_id=job["job_id"])
    upload = client.post(f"/v1/jobs/{job['job_id']}/plan", json=plan)
    assert upload.status_code == status.HTTP_202_ACCEPTED

    # 4. Status shows awaiting_approval with the stored plan.
    final = client.get(f"/v1/jobs/{job['job_id']}").json()
    assert final["state"] == "awaiting_approval"
    assert final["plan"] is not None
    assert final["plan"]["lineage"]["job_id"] == job["job_id"]
    assert final["plan"]["plan_id"] == plan["plan_id"]
