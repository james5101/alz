"""Key registry: ``key_id`` → ed25519 public key.

v1 is an in-memory map populated at startup. Later slices will back this
with an identity provider and rotation metadata. The registry satisfies
the ``PublicKeyResolver`` contract from :mod:`alz_schemas.validation`.
"""

from __future__ import annotations

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


class KeyRegistry:
    """In-memory mapping of ``key_id`` to public key."""

    def __init__(self, keys: dict[str, Ed25519PublicKey] | None = None) -> None:
        self._keys: dict[str, Ed25519PublicKey] = dict(keys or {})

    def register(self, key_id: str, public_key: Ed25519PublicKey) -> None:
        self._keys[key_id] = public_key

    def __call__(self, key_id: str) -> Ed25519PublicKey:
        """Resolve a key id. Raises :class:`KeyError` if unknown.

        The ``KeyError`` signature is the contract expected by
        ``alz_schemas.validation.validate_job`` / ``validate_plan``.
        """
        return self._keys[key_id]

    def __contains__(self, key_id: str) -> bool:
        return key_id in self._keys
