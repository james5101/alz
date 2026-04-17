"""Test fixtures for the control-plane API.

Uses the same ed25519 test keypair pattern as ``alz-schemas`` tests. Jobs
and plans are signed at test time with a session-scoped key that is also
registered in a :class:`KeyRegistry` passed to the FastAPI app.
"""

from __future__ import annotations

import base64
import copy
import uuid
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from fastapi.testclient import TestClient

from alz_controlplane import AppConfig, KeyRegistry, create_app
from alz_schemas.signing import sign_job, sign_plan

TEST_KEY_ID = "test-key-2026-q2"

# The control-plane package reuses the shared schema fixtures for
# unsigned job and plan templates so the test doubles match production
# payloads exactly.
SHARED_FIXTURES = (
    Path(__file__).parent.parent.parent / "alz-schemas" / "tests" / "fixtures"
)


# ---------------------------------------------------------------------------
# Key material
# ---------------------------------------------------------------------------


@pytest.fixture(scope="session")
def private_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


@pytest.fixture(scope="session")
def public_key(private_key: Ed25519PrivateKey) -> Ed25519PublicKey:
    return private_key.public_key()


@pytest.fixture(scope="session")
def key_registry(public_key: Ed25519PublicKey) -> KeyRegistry:
    reg = KeyRegistry()
    reg.register(TEST_KEY_ID, public_key)
    return reg


# ---------------------------------------------------------------------------
# App / client
# ---------------------------------------------------------------------------


@pytest.fixture
def app_config(tmp_path: Path, key_registry: KeyRegistry) -> AppConfig:
    return AppConfig(db_path=tmp_path / "alz.db", keys=key_registry)


@pytest.fixture
def client(app_config: AppConfig):
    app = create_app(app_config)
    with TestClient(app) as c:
        yield c


# ---------------------------------------------------------------------------
# Doc helpers
# ---------------------------------------------------------------------------


def _load_yaml(name: str) -> dict[str, Any]:
    with (SHARED_FIXTURES / name).open(encoding="utf-8") as fh:
        return yaml.safe_load(fh)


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
    """Return a unique ULID-shaped string (26 chars, Crockford alphabet)."""
    alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    raw = uuid.uuid4().int
    out = []
    for _ in range(26):
        out.append(alphabet[raw & 0x1F])
        raw >>= 5
    return "".join(reversed(out))


def _sign_job_doc(
    doc: dict[str, Any], private_key: Ed25519PrivateKey
) -> dict[str, Any]:
    normalized = _json_normalize(copy.deepcopy(doc))
    assert isinstance(normalized, dict)
    normalized.pop("signature", None)
    sig = sign_job(normalized, private_key)
    normalized["signature"] = {
        "algorithm": "ed25519",
        "key_id": TEST_KEY_ID,
        "value": base64.b64encode(sig).decode("ascii"),
    }
    return normalized


def _sign_plan_doc(
    doc: dict[str, Any], private_key: Ed25519PrivateKey, *, approvers: int = 0
) -> dict[str, Any]:
    normalized = _json_normalize(copy.deepcopy(doc))
    assert isinstance(normalized, dict)
    normalized.pop("signatures", None)
    sig = sign_plan(normalized, private_key)
    encoded = base64.b64encode(sig).decode("ascii")
    normalized["signatures"] = {
        "interpreter": {
            "algorithm": "ed25519",
            "key_id": TEST_KEY_ID,
            "value": encoded,
        },
        "approvers": [
            {
                "algorithm": "ed25519",
                "key_id": TEST_KEY_ID,
                "value": encoded,
                "approved_at": f"2026-04-16T15:{i:02d}:00Z",
            }
            for i in range(approvers)
        ],
    }
    return normalized


@pytest.fixture
def fresh_signed_job(private_key: Ed25519PrivateKey) -> Callable[..., dict[str, Any]]:
    """Factory: returns a freshly-signed bootstrap job with a unique job_id."""

    def _make(**overrides: Any) -> dict[str, Any]:
        doc = _json_normalize(copy.deepcopy(_load_yaml("valid_bootstrap.yaml")))
        assert isinstance(doc, dict)
        doc["job_id"] = _fresh_ulid()
        doc.update(overrides)
        return _sign_job_doc(doc, private_key)

    return _make


@pytest.fixture
def fresh_signed_plan(
    private_key: Ed25519PrivateKey,
) -> Callable[..., dict[str, Any]]:
    """Factory: returns a signed plan whose lineage.job_id is set to the given value."""

    def _make(*, job_id: str, approvers: int = 0, **overrides: Any) -> dict[str, Any]:
        doc = _json_normalize(copy.deepcopy(_load_yaml("valid_bootstrap_plan.yaml")))
        assert isinstance(doc, dict)
        doc["plan_id"] = _fresh_ulid()
        doc["lineage"]["job_id"] = job_id
        doc.update(overrides)
        return _sign_plan_doc(doc, private_key, approvers=approvers)

    return _make
