"""Drive the demo control-plane end-to-end.

Steps:
  1. Submit a signed bootstrap_workload job.
  2. Poll /v1/jobs/next as a pretend runner, lease the job.
  3. Sign a plan whose lineage points at the leased job, upload it.
  4. Post a signed approver block against the stored plan.
  5. Poll /v1/jobs/next?stage=execute, lease the approved job.
  6. Post an execution result (success).
  7. Upload one signed evidence artifact per required evidence_id; the
     final artifact flips the job to COMPLETE.
  8. GET /v1/jobs/{id} and print the final state.
  9. Demonstrate duplicate-job and tampered-signature rejections.

Requires ``scripts/demo_server.py`` to be running on localhost:8765.
"""

from __future__ import annotations

import base64
import copy
import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from alz_schemas.signing import sign_evidence, sign_job, sign_plan

BASE_URL = "http://127.0.0.1:8765"
KEY_PATH = Path(".demo-key.json")
FIXTURES = Path("packages/alz-schemas/tests/fixtures")


def _load_privkey() -> tuple[str, Ed25519PrivateKey]:
    data = json.loads(KEY_PATH.read_text())
    return data["key_id"], Ed25519PrivateKey.from_private_bytes(
        base64.b64decode(data["private"])
    )


def _json_normalize(value: Any) -> Any:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.isoformat().replace("+00:00", "Z")
    if isinstance(value, dict):
        return {k: _json_normalize(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_json_normalize(v) for v in value]
    return value


def _fresh_ulid() -> str:
    alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    raw = uuid.uuid4().int
    out = []
    for _ in range(26):
        out.append(alphabet[raw & 0x1F])
        raw >>= 5
    return "".join(reversed(out))


def _load_yaml(name: str) -> dict[str, Any]:
    with (FIXTURES / name).open(encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def _sign_job_doc(doc: dict[str, Any], key_id: str, priv: Ed25519PrivateKey) -> dict[str, Any]:
    doc = _json_normalize(copy.deepcopy(doc))
    doc.pop("signature", None)
    sig = sign_job(doc, priv)
    doc["signature"] = {
        "algorithm": "ed25519",
        "key_id": key_id,
        "value": base64.b64encode(sig).decode(),
    }
    return doc


def _sign_plan_doc(doc: dict[str, Any], key_id: str, priv: Ed25519PrivateKey) -> dict[str, Any]:
    doc = _json_normalize(copy.deepcopy(doc))
    doc.pop("signatures", None)
    sig = sign_plan(doc, priv)
    doc["signatures"] = {
        "interpreter": {
            "algorithm": "ed25519",
            "key_id": key_id,
            "value": base64.b64encode(sig).decode(),
        },
        "approvers": [],
    }
    return doc


def _print_step(n: int, title: str) -> None:
    print(f"\n--- {n}. {title} ".ljust(72, "-"))


def main() -> int:
    key_id, priv = _load_privkey()
    client = httpx.Client(base_url=BASE_URL, timeout=10.0)

    # 1. Submit.
    _print_step(1, "submit job")
    job = _json_normalize(_load_yaml("valid_bootstrap.yaml"))
    job["job_id"] = _fresh_ulid()
    signed_job = _sign_job_doc(job, key_id, priv)
    r = client.post("/v1/jobs", json=signed_job)
    print(f"POST /v1/jobs -> {r.status_code} {r.json()}")
    r.raise_for_status()
    job_id = r.json()["job_id"]

    # 2. Poll as runner.
    _print_step(2, "runner leases next job")
    r = client.get("/v1/jobs/next", params={"runner_id": "demo-runner"})
    print(f"GET /v1/jobs/next -> {r.status_code}")
    leased = r.json()
    print(f"  leased job_id={leased['job_id']} state={leased['state']} leased_by={leased['leased_by']}")
    assert leased["job_id"] == job_id

    # 3. Upload a signed plan.
    _print_step(3, "upload signed plan")
    plan = _json_normalize(_load_yaml("valid_bootstrap_plan.yaml"))
    plan["plan_id"] = _fresh_ulid()
    plan["lineage"]["job_id"] = job_id
    signed_plan = _sign_plan_doc(plan, key_id, priv)
    r = client.post(f"/v1/jobs/{job_id}/plan", json=signed_plan)
    print(f"POST /v1/jobs/{job_id}/plan -> {r.status_code} {r.json()}")
    r.raise_for_status()

    # 4. Approve.
    _print_step(4, "post approver signature")
    approver_sig_bytes = sign_plan(
        {k: v for k, v in signed_plan.items() if k != "signatures"}, priv
    )
    approval = {
        "algorithm": "ed25519",
        "key_id": key_id,
        "value": base64.b64encode(approver_sig_bytes).decode(),
        "approved_at": _json_normalize(datetime.now(timezone.utc)),
    }
    r = client.post(f"/v1/jobs/{job_id}/approvals", json=approval)
    print(f"POST /v1/jobs/{job_id}/approvals -> {r.status_code} {r.json()}")
    r.raise_for_status()

    # 5. Lease for execute.
    _print_step(5, "runner leases for execute")
    r = client.get(
        "/v1/jobs/next",
        params={"runner_id": "demo-runner", "stage": "execute"},
    )
    leased_exec = r.json()
    print(
        f"GET /v1/jobs/next?stage=execute -> {r.status_code} "
        f"state={leased_exec['state']} leased_by={leased_exec['leased_by']}"
    )
    r.raise_for_status()

    # 6. Post execution result (success).
    _print_step(6, "post execution result (success)")
    exec_result = {
        "status": "success",
        "runner_id": "demo-runner",
        "completed_at": _json_normalize(datetime.now(timezone.utc)),
        "operation_results": [
            {"op_id": op["op_id"], "status": "success"}
            for op in signed_plan["operations"]
        ],
    }
    r = client.post(f"/v1/jobs/{job_id}/execution", json=exec_result)
    print(f"POST /v1/jobs/{job_id}/execution -> {r.status_code} {r.json()}")
    r.raise_for_status()

    # 7. Attest: upload one artifact per required evidence_id.
    _print_step(7, "upload signed evidence artifacts")
    required_ids: list[str] = signed_job["evidence_requirements"]
    for eid in required_ids:
        artifact = {
            "evidence_artifact_id": _fresh_ulid(),
            "evidence_schema_version": "1.0.0",
            "evidence_id": eid,
            "job_id": job_id,
            "plan_id": signed_plan["plan_id"],
            "produced_at": _json_normalize(datetime.now(timezone.utc)),
            "produced_by": {
                "kind": "runner",
                "id": "demo-runner",
                "version": "alz-runner@demo",
            },
            "payload": {"stub": True, "evidence_id": eid},
        }
        artifact_sig = sign_evidence(artifact, priv)
        artifact["signature"] = {
            "algorithm": "ed25519",
            "key_id": key_id,
            "value": base64.b64encode(artifact_sig).decode(),
        }
        r = client.post(f"/v1/jobs/{job_id}/evidence", json=artifact)
        body = r.json()
        print(
            f"  POST .../evidence [{eid}] -> {r.status_code} "
            f"state={body.get('state')} outstanding={body.get('outstanding')}"
        )
        r.raise_for_status()

    # 8. Final status.
    _print_step(8, "read final status")
    r = client.get(f"/v1/jobs/{job_id}")
    final = r.json()
    print(f"GET /v1/jobs/{job_id} -> {r.status_code}")
    print(f"  state={final['state']}")
    print(f"  plan.plan_id={final['plan']['plan_id']}")
    print(f"  execution_result.status={final['execution_result']['status']}")
    print(f"  evidence_artifacts count={len(final['evidence_artifacts'])}")

    # 9. Demonstrate rejection: submit same job again -> 409.
    _print_step(9, "negative: resubmit same job -> 409")
    r = client.post("/v1/jobs", json=signed_job)
    print(f"POST /v1/jobs (dup) -> {r.status_code} {r.json()}")
    assert r.status_code == 409

    # 10. Demonstrate rejection: tampered signature -> 401.
    _print_step(10, "negative: tamper with signed job -> 401")
    tampered = copy.deepcopy(signed_job)
    tampered["job_id"] = _fresh_ulid()  # make it a "new" job_id
    tampered["parameters"]["workload_name"] = "tampered-after-signing"
    r = client.post("/v1/jobs", json=tampered)
    print(f"POST /v1/jobs (tampered) -> {r.status_code} {r.json()}")
    assert r.status_code == 401

    print("\nOK — end-to-end demo succeeded.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
