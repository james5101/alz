# Agentic Landing Zones

Self-hosted platform that provisions SOC 2-aligned cloud workloads from declarative job documents and emits audit-ready evidence as a byproduct.

- [agentic-landing-zones-design.md](agentic-landing-zones-design.md) — product strategy, architecture, scope. **Source of truth.**
- [CLAUDE.md](CLAUDE.md) — architectural invariants, MVP scope, and a live implementation-status section.

## Repo layout

```
packages/
  alz-schemas/       JSON Schemas + pydantic models for jobs, plans, and packs.
                     Signing + verification (ed25519 over RFC 8785 canonical JSON).
                     Pack loader with cross-reference integrity.
                     Deterministic tarball packaging for pack distribution (§6.9).
  alz-controlplane/  FastAPI control-plane service. SQLite-backed JobStore,
                     in-memory KeyRegistry. Endpoints: submit, pull, plan upload, status.
scripts/             demo_server.py + demo_client.py — end-to-end live demo over real HTTP.
agentic-landing-zones-design.md  Design doc (authoritative).
CLAUDE.md            Project guidelines + implementation status.
```

Fixture pack lives at `packages/alz-schemas/tests/fixtures/pack/` and is intentionally minimal (1 control / 1 rule / 1 module / 1 evidence / 1 intent) while Month 2 content work is pending.

## Quick start

Requires Python 3.12. The workspace is configured for [uv](https://docs.astral.sh/uv/) but works fine with plain pip + venv.

### With uv (preferred)

```bash
uv sync
uv run pytest packages/ -v
```

### With pip + venv

```bash
python -m venv .venv
.venv/Scripts/activate            # Windows
# source .venv/bin/activate       # macOS/Linux

pip install -e packages/alz-schemas
pip install -e packages/alz-controlplane
pip install pytest pytest-asyncio httpx pyyaml

python -m pytest packages/ -v
```

## Live end-to-end demo

Two shells. The server persists an ed25519 keypair to `.demo-key.json` (gitignored) and writes a fresh SQLite DB each run.

```bash
# Shell 1 — run the control-plane on 127.0.0.1:8765
python scripts/demo_server.py

# Shell 2 — sign and submit a job, lease it as a runner,
#           upload a signed plan, read back final status.
python scripts/demo_client.py
```

Expected output walks through:

1. `POST /v1/jobs` → 201 (signed bootstrap_workload job accepted)
2. `GET /v1/jobs/next?runner_id=demo-runner` → 200 (atomically leased)
3. `POST /v1/jobs/{id}/plan` → 202 (plan signed and stored, state → `awaiting_approval`)
4. `GET /v1/jobs/{id}` → 200 (job + plan + lineage)
5. Duplicate submission → 409
6. Tampered-after-signing submission → 401

## Architectural invariants (short version)

Full list in [CLAUDE.md](CLAUDE.md). The load-bearing ones:

- **Jobs are declarative, signed documents.** Never free-form function calls.
- **The interpret/execute boundary is a serializable plan document**, not shared in-process state.
- **Pull, never push.** The runner polls; no inbound network listeners on it.
- **Standards packs are 5-layer directories**: controls / rules / modules / evidence / intents.
- **No telemetry, ever.** Design-partner program replaces it.
- **Intent types are a closed enum.**
- **Evidence is required for job completion.** Execute success is not sufficient.

## Status

See the **Implementation status** section of [CLAUDE.md](CLAUDE.md) for current progress against the §7.3 milestone plan. In short: Month 1 foundation is complete, Month 2 pack v1 is mostly complete (schemas + loader + distribution landed, fixture content pending), Month 3 control-plane API has submit + pull + plan upload working end-to-end.
