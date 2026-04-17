# Agentic Landing Zones — Design Document

**Status:** Early design, pre-MVP
**Owner:** James
**Last updated:** 2026-04-16
**Purpose:** Capture product decisions and architecture for handoff to Claude Code and future design conversations.

---

## 1. Product summary

**What it is:** A self-hosted platform that lets a DevSecOps or platform team say, in natural language or a simple form, "provision a new SOC 2-aligned AWS workload for the payments team, staging environment, restricted data classification" — and get back, in minutes rather than weeks, a fully bootstrapped environment: repository created with branch protection, AWS account provisioned in the correct OU, Terraform state backend wired up (S3 + DynamoDB), CI pipelines configured, guardrails applied, and an **audit-ready evidence artifact** documenting exactly which compliance controls were satisfied and how.

**What makes it different:** Existing tools (Backstage, Port, Cortex, env0, Spacelift) are catalogs and workflow engines with humans in the loop at every step. This product puts an agent in the loop, driven by versioned compliance packs, producing evidence as a byproduct of provisioning — not as a separate workflow.

**Vertical focus:** Fintech / SOC 2 first. Expand to PCI-DSS, HIPAA, FedRAMP later once the pack authoring process is mature.

**Deployment model:** Pure self-hosted (Helm chart + Terraform module). No SaaS component. No telemetry, not even optional. Customers run the entire stack in their own cloud.

---

## 2. Strategic decisions

### 2.1 Vertical: fintech / SOC 2 first

Healthcare (HIPAA) and defense (FedRAMP/CMMC) are harder sells with longer cycles. SOC 2 is the most common compliance framework across tech companies — not just fintech — so the TAM is larger than it first appears. James's DevSecOps background with compliance and incident response experience maps directly to this buyer (head of platform, head of security).

Expand order: SOC 2 → PCI-DSS → HIPAA → FedRAMP. Each new pack is additive; the engine doesn't change.

### 2.2 Deployment: pure self-hosted, no telemetry

Chosen for path of least resistance with regulated buyers:

- No vendor risk review for data processing (we don't process customer data)
- No SOC 2 Type II required of us to sell to SOC 2 buyers
- Platform teams prefer operating infrastructure themselves
- Single-tenant deployments simplify v1 engineering (no multi-tenancy)

**Feedback loop replacement for telemetry:** design partner program (3–5 early customers with weekly calls and direct access), plus customer-initiated evidence-bundle sharing for debugging (customer chooses when to send a redacted bundle with a bug report).

**Secondary recommendation (optional):** open-source the agent runner component (not the control plane / authoring tools). Creates a community feedback loop that offsets the lack of telemetry. See GitLab Runner model.

### 2.3 Moat

Not the LLM. Not "agentic" as a category. The moat is:

1. **Compliance IP:** standards packs maintained better than anyone else's — updated as frameworks evolve, pre-mapped to controls auditors actually test, battle-tested in real audits.
2. **Evidence artifact:** collapsing provisioning + evidence collection into one workflow. Existing tools do these separately. Doing them together is genuinely new.

Pitch the product as **"compliance-as-code for infrastructure, with an agentic front end,"** not **"an AI agent that bootstraps landing zones."** The former is defensible. The latter will be commoditized by GitHub/GitLab/HashiCorp within 18 months.

---

## 3. Architecture overview

Three logical layers, plus the intake and the output:

```
Intake (chat / form / API)
    ↓
Agent layer          ← orchestrates, approvals, rollback
    ↓
Standards layer      ← naming, tagging, modules, guardrails as code
    ↓
Control plane        ← dashboard, audit, RBAC, drift, cost (self-hosted)
    ↓
Provisioned infrastructure (repos, accounts, state backends)
```

The **standards layer is the customer's IP (composable from our packs + their policy)**. The **agent layer is our IP**. The **control plane is the operational UI** and lives in the customer's cloud in self-hosted mode.

---

## 4. The agent runner protocol

### 4.1 Core principle: declarative jobs, local execution, evidence by default

Every unit of work is a signed, declarative **job** placed on a queue. The runner pulls jobs (never pushes), interprets them against a standards pack, produces a plan document, gates on approval, executes, and produces evidence.

### 4.2 Pull, not push

The runner exposes no inbound network endpoints. It polls or long-polls a queue for work. This unlocks ~90% of enterprise deployment scenarios because customers only need to allow outbound HTTPS from the runner.

Precedent: GitHub Actions runners, GitLab runners, CircleCI runners, Buildkite agents.

### 4.3 Three-stage execution model

The runner is architecturally three separate stages with clean boundaries:

1. **Interpret** — LLM turns the declarative job + standards pack into a concrete plan document. This is where the model lives. Plan document is serializable JSON.
2. **Execute** — reads the plan document and runs it. No LLM access. No network beyond what the plan requires. Pure mechanics: `terraform apply`, GitHub API, state backend provisioning.
3. **Attest** — produces the evidence artifact. Signed, immutable, schema-validated.

**Approval gate** sits between interpret and execute. For production-touching or restricted-data jobs, a human reviews the plan document before execute runs.

### 4.4 Critical architectural invariant

**The boundary between interpret and execute is a serializable plan document, not a function call.**

This is the single highest-leverage decision in the architecture. It enables:

- Human approval gates (humans review plans, not LLM reasoning)
- Replay (rerun execute against a historical plan for debugging)
- Future air-gapped deployments (interpret in one network, move plan, execute in another)
- LLM swapping without touching execution code
- Auditability (plan is the thing that got approved and executed, not "what the LLM decided")

### 4.5 Deployment mode design discipline

Even though v1 is pure self-hosted, the agent runner must be designed as if it might run remotely from the control plane someday. Concretely: **never depend on shared in-process state between agent and control plane**. Treat the in-process case as a degenerate form of the distributed case. This preserves optionality for future hybrid or SaaS offerings without a rewrite.

---

## 5. Job schema

### 5.1 Principles

1. **Declarative intent, not imperative instructions.** The job says *what* to provision; the interpreter decides *how*.
2. **Standards pack and policy constraints are separate and both required.** Pack = vendor's opinion about good. Policy = customer's guardrails. Effective rules = union, with deny taking precedence.
3. **Evidence is first-class.** A job isn't complete until required evidence is produced.

### 5.2 The eight fields

Jobs are structured documents with these fields, readable top-to-bottom as an auditor would:

| # | Field | Purpose |
|---|-------|---------|
| 1 | Identity | `job_id`, `schema_version`, `submitted_at`, `submitted_by`, `correlation_id` |
| 2 | Intent | Typed discriminator from a closed enum (`bootstrap_workload`, `decommission_workload`, etc.) |
| 3 | Parameters | JSON object whose schema is determined by `intent_type` |
| 4 | Standards pack ref | Pinned `id` + `version` — never "latest" |
| 5 | Policy constraints | Customer's own guardrails, applied on top of the pack |
| 6 | Approval requirements | Named policy (`two-person-restricted-data`, etc.) |
| 7 | Evidence requirements | List of attestations that must come back |
| 8 | Signature | Detached ed25519 signature over fields 1–7 |

### 5.3 Example job

```yaml
job_id: 01HF8K2N3RQ5M7XZW4V8B6DQ2P
schema_version: "1.0.0"
submitted_at: 2026-04-16T14:22:08Z
submitted_by:
  kind: user
  id: james@acmefinance.com
  auth_method: oidc
  auth_issuer: https://sso.acmefinance.com
correlation_id: null

intent_type: bootstrap_workload

parameters:
  workload_name: payments-ledger
  environment: staging
  cloud_provider: aws
  region: us-east-1
  team_ownership: payments-platform
  data_classification: restricted
  compliance_scope: [soc2, pci-dss-v4]
  cost_center: cc-4471

standards_pack:
  id: soc2-type2-aws
  version: "2.3.1"

policy_constraints:
  allowed_regions: [us-east-1, us-east-2]
  forbidden_ous: [prod, shared-services]
  max_monthly_cost_usd: 500
  require_kms_cmk: true
  forbidden_iam_actions: ["iam:*", "*:*"]

approval_policy:
  policy_name: two-person-restricted-data

evidence_requirements:
  - resource_inventory
  - iam_policy_hashes
  - encryption_at_rest_verified
  - vpc_flow_logs_enabled
  - cloudtrail_enabled_and_immutable
  - backup_policy_attached

signature:
  algorithm: ed25519
  key_id: sso-oidc-james@acmefinance.com-2026-q2
  value: MEQCIE...
```

### 5.4 Intent enum is closed

`intent_type` MUST be from a closed enum. Never free-form string. Starting set:

- `bootstrap_workload`
- `decommission_workload`
- `rotate_standards_pack`
- `apply_drift_remediation`
- `provision_state_backend`

Grow deliberately, one at a time, with a design review per addition.

---

## 6. Standards pack format

### 6.1 Five-layer structure

Each pack is a directory of structured files, not a single document. Five layers, each with a single audience:

```
soc2-type2-aws/
  pack.yaml                      # manifest + metadata
  controls/
    cc6.1-logical-access.yaml
    cc6.6-encryption-in-transit.yaml
    cc6.7-encryption-at-rest.yaml
    cc7.2-system-monitoring.yaml
  rules/
    iam-no-wildcard-actions.yaml
    kms-cmk-required-restricted.yaml
    s3-block-public-access.yaml
    cloudtrail-multi-region.yaml
  modules/
    aws-workload-account.yaml
    s3-logging-bucket.yaml
    vpc-with-flow-logs.yaml
  evidence/
    resource-inventory.yaml
    iam-policy-hashes.yaml
    encryption-at-rest-verified.yaml
  intents/
    bootstrap_workload.yaml
    provision_state_backend.yaml
```

### 6.2 Layer responsibilities

| Layer | Audience | Responsibility |
|-------|----------|---------------|
| Controls | Auditor | Authoritative statement of framework requirement. One file per control. Citation target. |
| Rules | Interpreter, attest stage | Single, checkable, implementable requirement. Many-to-one with controls. |
| Modules | Interpreter | Approved, pinned Terraform modules. Pre-vetted building blocks. |
| Evidence | Attest stage, auditor | Schema of each attestation. Collection method. Signing requirements. |
| Intents | Intake UX, interpreter | Top-level composition. Maps intent + parameters to rules/modules/evidence. |

Cross-references flow upward toward controls. Never sideways. Never circular.

### 6.3 Example: control

```yaml
# controls/cc6.1-logical-access.yaml
id: CC6.1
framework: SOC2
framework_version: "2017-TSC"
title: Logical and physical access controls
statement: |
  The entity implements logical access security software, infrastructure,
  and architectures over protected information assets to protect them
  from security events to meet the entity's objectives.
category: common-criteria
audit_artifacts_required:
  - iam_policy_hashes
  - access_review_evidence
  - mfa_enforcement_proof
related_controls: [CC6.2, CC6.3]
source: https://www.aicpa-cima.com/resources/landing/...
```

### 6.4 Example: rule

```yaml
# rules/iam-no-wildcard-actions.yaml
id: iam-no-wildcard-actions
satisfies_controls: [CC6.1, CC6.3]
applicable_when:
  cloud_provider: aws
  data_classification: [internal, confidential, restricted]
enforcement:
  mode: deny
  check_type: policy
  expression:
    type: policy-document-scan
    forbidden_actions: ["*:*", "iam:*"]
    forbidden_resources_with_action:
      - action: "*"
        resource: "*"
rationale: |
  Wildcard IAM actions grant more privilege than any workload needs
  and violate least-privilege. CC6.1 requires logical access controls
  commensurate with the sensitivity of the data.
remediation_hint: |
  Enumerate the specific actions the workload requires. If unknown,
  start by denying wildcards and allowing only the actions surfaced
  by CloudTrail during load testing.
exceptions_allowed: false
```

### 6.5 Example: module

```yaml
# modules/aws-workload-account.yaml
id: aws-workload-account
module_source: git::https://github.com/acme/terraform-modules.git//aws-workload-account
module_version: "3.4.2"
module_hash: sha256:a7b3...
implements_rules:
  - iam-no-wildcard-actions
  - cloudtrail-multi-region
  - vpc-flow-logs-enabled
  - s3-block-public-access
  - kms-cmk-required-restricted
applicable_when:
  cloud_provider: aws
  intent_type: bootstrap_workload
inputs:
  required: [workload_name, environment, data_classification]
  optional: [cost_center, team_ownership]
outputs_attestations:
  - resource_inventory
  - iam_policy_hashes
  - encryption_at_rest_verified
```

**Critical:** modules *implement* rules, they don't *replace* them. Rules are re-evaluated against provisioned state after execute. Using an approved module is not sufficient evidence on its own.

### 6.6 Example: evidence

```yaml
# evidence/iam-policy-hashes.yaml
id: iam-policy-hashes
satisfies_controls: [CC6.1, CC6.3]
produced_by_modules: [aws-workload-account, aws-sandbox-account]
schema:
  type: object
  required: [job_id, captured_at, account_id, policies]
  properties:
    job_id: { type: string }
    captured_at: { type: string, format: date-time }
    account_id: { type: string }
    policies:
      type: array
      items:
        type: object
        required: [arn, name, policy_document_sha256, attached_to]
        properties:
          arn: { type: string }
          name: { type: string }
          policy_document_sha256: { type: string }
          attached_to: { type: array, items: { type: string } }
collection_method:
  type: aws-sdk
  api_calls:
    - service: iam
      operation: ListPolicies
      scope: Scope=Local
    - service: iam
      operation: GetPolicyVersion
signing:
  required: true
  algorithm: ed25519
  signer: agent-runner-key
```

### 6.7 Example: intent

```yaml
# intents/bootstrap_workload.yaml
id: bootstrap_workload
description: Provision a new workload account with SOC 2-aligned defaults
parameter_schema:
  required: [workload_name, environment, cloud_provider, data_classification]
  properties:
    environment: { enum: [dev, staging, prod, sandbox] }
    cloud_provider: { enum: [aws] }
    data_classification: { enum: [public, internal, confidential, restricted] }
composition:
  always_enforce:
    - iam-no-wildcard-actions
    - cloudtrail-multi-region
    - s3-block-public-access
  conditional:
    - when: { data_classification: [confidential, restricted] }
      enforce:
        - kms-cmk-required-restricted
        - vpc-flow-logs-enabled
        - backup-policy-attached
    - when: { environment: prod }
      enforce:
        - two-person-approval-required
        - change-window-policy-attached
  modules:
    primary: aws-workload-account
  evidence_always:
    - resource_inventory
    - iam_policy_hashes
  evidence_conditional:
    - when: { data_classification: [confidential, restricted] }
      collect:
        - encryption_at_rest_verified
        - vpc_flow_logs_enabled
```

### 6.8 Pack versioning

Strict semver:

- **Major** — rule added or enforcement tightened; existing jobs may now fail validation that previously passed
- **Minor** — rule added in warn-mode only, or new evidence type added
- **Patch** — wording fixes, rationale clarifications, no behavior change

### 6.9 Pack distribution

Content-addressable. Pack is a tarball with a manifest; manifest has a hash; hash is what jobs reference. Runner verifies hash on download. Distribution channel is flexible (public GitHub release, private S3, air-gapped USB).

Updates are pull, never push. Customers pull on their schedule. New versions announce themselves via a registry API but never force-update.

### 6.10 Three traps to avoid

1. **Treating the pack as code instead of data.** Rules must be declarative in v1. Escape hatch for Turing-complete checks is a single `custom_check` rule type referencing external Rego, not the default.
2. **Making packs customer-editable in v1.** Customers get policy constraints (in jobs) and rule exceptions (with approval workflow). Pack editing waits until year two.
3. **Collapsing rules and modules into one layer.** Module = intent to be compliant. Rule = verification of actual compliance. Both required; rules run against post-apply state to catch drift and module regressions.

---

## 7. MVP scope

### 7.1 In scope for v1

- One intent: `bootstrap_workload`
- One cloud: AWS
- One pack: `soc2-type2-aws` (partial — CC6.1, CC6.3, CC6.6, CC6.7, CC7.2)
- Job schema implementation with signing and validation
- Interpret / execute / attest three-stage runner
- Approval gate with one built-in policy (`two-person-restricted-data`)
- Evidence artifact generation for the 5–6 attestations defined in the pack
- Minimal CLI + web UI for intake
- Self-hosted Helm chart and Terraform module for deployment

### 7.2 Explicitly out of scope for v1

- Multi-cloud (GCP, Azure)
- Additional packs (PCI, HIPAA, FedRAMP)
- Customer-authored pack extensions
- Telemetry of any kind
- Multi-tenancy
- Cost attribution and FinOps integration
- Drift remediation (only detection in v1)
- SAML/SCIM (OIDC only for v1)

### 7.3 First milestones

**Month 1 — Foundation**
- Agent runner protocol design document (this document + deeper dives)
- Job schema v1.0.0 with JSON Schema validation
- Plan document format v1.0.0
- Signing and verification library

**Month 2 — Pack v1**
- SOC 2 pack with 5 controls, 15 rules, 3 modules, 6 evidence types, 1 intent
- Pack distribution + versioning mechanism
- Standards-pack MCP server (reuse prior work as foundation)

**Month 3 — Runner + UI**
- Three-stage runner (interpret/execute/attest)
- Approval gate workflow
- Minimal web UI for intake + approval
- CLI for submitting jobs

**Month 4 — Design partner outreach**
- Helm chart and Terraform module for self-hosted deployment
- Demo environment with end-to-end flow
- 10 conversations with potential design partners

---

## 8. Open questions to resolve

### 8.1 Product

- Which 3–5 design partners do we target? Existing DevSecOps network first.
- What's the pricing model? Per-workload-provisioned feels right ($500/bootstrap + $100/month managed) but needs validation.
- Open source the runner, yes or no? Strong lean toward yes for community feedback loop.

### 8.2 Architecture

- **Rule enforcement language:** declarative DSL for v1 (YAML schemas with typed checks) vs. OPA/Rego. Lean declarative; OPA as escape hatch. **This is the next design conversation.**
- **Plan document format:** what exactly does the interpret stage emit? JSON with a closed schema per intent type.
- **Authentication of job submitters:** OIDC-only in v1. Service accounts via OIDC workload identity, not static keys.
- **Approval UI:** web UI with a deep-link from Slack notifications. Not Slack-native in v1 (too much integration burden).

### 8.3 Business

- SOC 2 Type II for the company itself — when? Likely year two, after 5 paying customers.
- Legal entity and contracts — standard B2B software agreement, not SaaS agreement (important distinction given self-hosted model).

---

## 9. Glossary

- **Agentic Landing Zone** — the product. An LZ that bootstraps itself from declarative intent, with an agent composing standards packs and emitting audit evidence.
- **Standards pack** — versioned directory of controls, rules, modules, evidence schemas, and intents for a given framework (e.g., `soc2-type2-aws`).
- **Job** — signed, declarative document describing a unit of work to be done.
- **Plan document** — output of interpret stage; input to execute stage. Serializable, reviewable, replayable.
- **Evidence artifact** — signed bundle of attestations produced by the attest stage. The output auditors actually care about.
- **Control** — authoritative framework requirement (e.g., SOC 2 CC6.1).
- **Rule** — single checkable requirement in a standards pack. Many-to-one with controls.
- **Module** — pre-vetted Terraform module that implements rules by construction.
- **Intent** — top-level composition in a pack. Maps parameters to rules, modules, evidence.
- **Policy constraints** — customer's own guardrails, applied on top of the pack's rules.
- **Approval gate** — workflow step between interpret and execute where a human reviews the plan document.

---

## 10. What to build next (next design conversation)

**Rule enforcement — declarative check language.** What does the DSL look like in practice? How do we handle:

- Static checks (does this policy document contain forbidden actions?)
- Runtime checks (is CloudTrail actually enabled in the provisioned account?)
- Composite checks (are all S3 buckets both encrypted AND private?)
- Conditional checks (only apply this rule to buckets with a specific tag)

Goal is a language expressive enough to handle 90% of SOC 2 rules without escape hatches, simple enough that an auditor can read a rule file and understand what it does.
