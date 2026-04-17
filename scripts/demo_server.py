"""Run the control-plane on localhost:8765 with a known ed25519 keypair.

The keypair is written to ``./.demo-key.json`` so the client script can
sign documents with the matching private key. This is a dev-demo only
and must not be used in any trust boundary.
"""

from __future__ import annotations

import base64
import json
import os
import sys
from pathlib import Path

import uvicorn
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from alz_controlplane import AppConfig, KeyRegistry, create_app

KEY_ID = "demo-key"
KEY_PATH = Path(".demo-key.json")
DB_PATH = Path(".demo.db")


def _load_or_create_keypair() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    if KEY_PATH.is_file():
        data = json.loads(KEY_PATH.read_text())
        priv = Ed25519PrivateKey.from_private_bytes(base64.b64decode(data["private"]))
        return priv, priv.public_key()
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    KEY_PATH.write_text(
        json.dumps(
            {
                "key_id": KEY_ID,
                "private": base64.b64encode(
                    priv.private_bytes(
                        encoding=serialization.Encoding.Raw,
                        format=serialization.PrivateFormat.Raw,
                        encryption_algorithm=serialization.NoEncryption(),
                    )
                ).decode(),
                "public": base64.b64encode(
                    pub.public_bytes(
                        encoding=serialization.Encoding.Raw,
                        format=serialization.PublicFormat.Raw,
                    )
                ).decode(),
            },
            indent=2,
        )
    )
    return priv, pub


def main() -> int:
    # Fresh DB per run so the demo is reproducible.
    if DB_PATH.exists():
        DB_PATH.unlink()
    _, pub = _load_or_create_keypair()
    keys = KeyRegistry({KEY_ID: pub})
    app = create_app(AppConfig(db_path=DB_PATH, keys=keys))
    print(f"alz-controlplane listening on http://127.0.0.1:8765  (key_id={KEY_ID})")
    uvicorn.run(app, host="127.0.0.1", port=8765, log_level="warning")
    return 0


if __name__ == "__main__":
    sys.exit(main())
