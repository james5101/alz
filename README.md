# Agentic Landing Zones

Self-hosted platform that provisions SOC 2-aligned cloud workloads from declarative job documents and emits audit-ready evidence as a byproduct.

- [agentic-landing-zones-design.md](agentic-landing-zones-design.md) — product strategy, architecture, scope. Source of truth.
- [CLAUDE.md](CLAUDE.md) — development guidelines and architectural invariants.

## Layout

```
packages/
  alz-schemas/   Job, plan, and pack schemas + signing library (Month 1)
packs/           Standards packs (Month 2, not yet populated)
```

## Development

Requires Python 3.12 and [uv](https://docs.astral.sh/uv/).

```bash
# One-time: install uv
pip install uv

# Sync the workspace
uv sync

# Run tests
uv run pytest

# Lint + type-check
uv run ruff check .
uv run mypy packages
```
