# CLAUDE.md — Agentic Landing Zones

This repo (or the work inside it) is the **Agentic Landing Zones** product, a self-hosted compliance-as-code platform with an agentic front end. Before doing any design, architecture, or implementation work in this codebase, read `agentic-landing-zones-design.md` in full. That document is the source of truth for product strategy, architecture, and scope.

## What this product is, in one line

A self-hosted platform that provisions SOC-2-aligned cloud workloads from natural-language intent and emits audit-ready evidence as a byproduct.

## Non-negotiable architectural invariants

These constraints are load-bearing. Do not relax them without an explicit design review.

1. **Jobs are declarative documents, not function calls.** Every unit of work is a signed YAML/JSON document that fully describes intent, parameters, pack reference, policy constraints, approval requirements, and evidence requirements. The schema is in the design doc, section 5.
2. **The interpret/execute boundary is a serializable plan document.** Interpret consumes a job and a pack; produces a plan. Execute consumes a plan; produces changes. Attest consumes execution results; produces evidence. Do not let these stages share in-process state beyond the plan document.
3. **Pull, never push.** The agent runner polls for work. It exposes no inbound network endpoints.
4. **Standards packs are five-layer directories.** Controls / rules / modules / evidence / intents. Rules are declarative, not Turing-complete. Modules implement rules but do not replace rule evaluation. See section 6.
5. **Pure self-hosted, no telemetry.** The product does not phone home. Not even optionally. Not in v1. Design partner program and customer-initiated evidence-bundle sharing replace telemetry.
6. **Intent types are a closed enum.** Never free-form strings. Starting set: `bootstrap_workload`, `decommission_workload`, `rotate_standards_pack`, `apply_drift_remediation`, `provision_state_backend`.
7. **Evidence is required for job completion.** A job is not complete until all required attestations are produced. Execute success is not sufficient.

## MVP scope reminder

- One intent: `bootstrap_workload`
- One cloud: AWS
- One pack: partial SOC 2 Type II
- Deployment: Helm chart + Terraform module
- Auth: OIDC only
- UI: minimal web + CLI

Everything else listed in section 7.2 of the design doc is out of scope for v1.

## What to do when asked to implement something

1. Check the design doc to confirm the request is in v1 scope.
2. If in scope, check section 5 (job schema) and section 6 (pack format) for the relevant contracts.
3. Preserve the architectural invariants above. If a request would violate one, flag it and propose an alternative before coding.
4. Prefer declarative formats (YAML/JSON schemas) over imperative code wherever the design allows.

## What to do when asked to extend the design

Changes to the design doc should be additive. If a proposed change would break an invariant, alter the job schema, or change the pack layer structure, treat it as a design decision that requires an explicit discussion — not a code change.

## Implementation status

Keep this section updated as slices land so future sessions don't re-derive state by exploration.

### Repo layout
- `packages/alz-schemas/` — normative JSON Schemas + pydantic models for jobs, plans, and packs; signing + verification library; pack loader and deterministic tarball distribution.
- `packages/alz-controlplane/` — FastAPI control-plane service with a SQLite-backed `JobStore` and an in-memory `KeyRegistry`.
- `scripts/demo_server.py` and `scripts/demo_client.py` — end-to-end live demo (uvicorn + signed submit/poll/plan upload over real HTTP).

### Month 1 — Foundation ✅
- Job schema v1.0.0 (`job.schema.json` + per-intent `parameters/*.schema.json`).
- Plan schema v1.0.0 with per-operation sub-schemas (`apply_terraform_module`, `evaluate_rule`, `collect_evidence`) and a `MUTATING_OP_TYPES` frozenset.
- Signing + verification over canonical JSON (RFC 8785) using ed25519. Jobs have one signature; plans have interpreter + N approver signatures, all over the same canonical bytes.
- Two-pass validation: JSON Schema structural pass, then pydantic typed-model pass, then signature pass.

### Month 2 — Pack v1 — mostly done
- 5-layer pack schemas (`pack.schema.json` + `pack_layers/{control,rule,module,evidence,intent}.schema.json`).
- Pack loader with cross-reference integrity (`rule → control`, `module → rule`, `evidence → control+module`, `intent → rule+module+evidence`, manifest `supported_intents → intent files`).
- §6.9 pack distribution: deterministic `.tar.gz` build (zeroed mtime/uid/gid, USTAR format, gzip `mtime=0`) and whole-tarball sha256 as the canonical pack hash. Safe extraction with `filter="data"` + explicit Zip-Slip guards.
- Fixture pack at `packages/alz-schemas/tests/fixtures/pack/` is **minimal (1 control / 1 rule / 1 module / 1 evidence / 1 intent)** — the design doc spec is 5/15/3/6/1. Growing the pack to spec is pure content work.
- Not yet done: `alz pack` CLI, pack-registry endpoint, standards-pack MCP server.

### Month 3 — Runner + UI — mostly done (lifecycle closed)
- Control-plane HTTP API with eight endpoints:
  - `POST /v1/jobs` — validate signature + schema, persist, 201.
  - `GET /v1/jobs/{id}` — return state + stored job + plan + execution_result + evidence_artifacts.
  - `GET /v1/jobs/next?runner_id=...&stage=interpret|execute` — atomically lease oldest SUBMITTED (interpret) or APPROVED (execute) job under `BEGIN IMMEDIATE`; 204 when empty. Default stage is `interpret`.
  - `POST /v1/jobs/{id}/plan` — validate plan signatures + lineage-matches-URL, transition to `awaiting_approval`, 202.
  - `POST /v1/jobs/{id}/approvals` — verify approver signature against stored plan's canonical bytes, append to `plan.signatures.approvers`, transition to `approved`, 202. MVP threshold: 1 approval. Dedupes by `key_id`.
  - `POST /v1/jobs/{id}/execution` — runner posts execution result `{status, runner_id, completed_at, operation_results}`; validates runner_id matches leased_by (403 on mismatch); success → `attesting`, failure → `failed`, 202.
  - `POST /v1/jobs/{id}/evidence` — runner uploads a signed evidence artifact. Validates envelope schema + signature + `job_id`/`plan_id` lineage + `produced_by.id` matches leased_by + `evidence_id ∈ job.evidence_requirements`. Rejects duplicates by `(job_id, evidence_id)`. The artifact that satisfies the full required set flips the job to `complete`; partial uploads stay `attesting` and return `outstanding` in the response.
- Evidence artifact envelope (design doc §4.3): `evidence_artifact.schema.json` + `EvidenceArtifact` pydantic model + `sign_evidence` / `verify_evidence_signature` + `validate_evidence`. Per-`evidence_id` payload schema validation is deliberately deferred to runner/control-plane integration with the standards pack — envelope only at the control plane.
- Status codes: 401 (bad sig / unknown key), 403 (runner mismatch), 404 (unknown job), 409 (duplicate / wrong state), 422 (schema / lineage mismatch / evidence-not-required).
- Job state machine now reaches `complete`: `submitted → leased → awaiting_approval → approved → executing → attesting → complete / failed`.
- Not yet done: interpreter service (tests fake plans by hand), web UI, CLI, OIDC at the HTTP layer.

### Auth posture
- Document-level ed25519 signatures are the only authenticity check today. The `KeyRegistry` is populated in-process at startup.
- HTTP-level OIDC (the v1 requirement in §7.1) is a deliberate follow-up. Safe for a trusted internal network only until OIDC lands.

### Job state machine (current)
```
SUBMITTED ──(GET /v1/jobs/next)──▶ LEASED ──(POST /v1/jobs/{id}/plan)──▶ AWAITING_APPROVAL
    ──(POST /v1/jobs/{id}/approvals)──▶ APPROVED
    ──(GET /v1/jobs/next?stage=execute)──▶ EXECUTING
    ──(POST /v1/jobs/{id}/execution, success)──▶ ATTESTING
    ──(POST /v1/jobs/{id}/evidence × N, full set collected)──▶ COMPLETE
    ──(POST /v1/jobs/{id}/execution, failure)──▶ FAILED
```

## Running things locally

This environment uses Python 3.12 in `.venv/`. `uv` is **not** installed despite the workspace config — invoke the venv interpreter directly.

- Tests: `.venv/Scripts/python.exe -m pytest packages/ -v`
- Live end-to-end demo:
  - Shell 1: `.venv/Scripts/python.exe scripts/demo_server.py` (binds 127.0.0.1:8765, persists an ed25519 keypair to `.demo-key.json`).
  - Shell 2: `.venv/Scripts/python.exe scripts/demo_client.py` (signs and drives a full submit → lease → plan → approve → execute-lease → execute-result → evidence × N → COMPLETE, plus duplicate-job and tampered-signature rejection).

Both test runs and the live demo must stay green as new slices land.
