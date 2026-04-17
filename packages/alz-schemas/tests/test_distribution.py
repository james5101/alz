"""Tests for pack tarball packaging, hashing, and verification (§6.9)."""

from __future__ import annotations

import gzip
import io
import shutil
import tarfile
import time
from pathlib import Path

import pytest

from alz_schemas import (
    Pack,
    PackDistributionError,
    build_pack_tarball,
    compute_pack_tarball_hash,
    load_pack_from_tarball,
    verify_pack_tarball,
)

FIXTURES_PACK = Path(__file__).parent / "fixtures" / "pack"


# ---------------------------------------------------------------------------
# Build + hash
# ---------------------------------------------------------------------------


def test_build_pack_tarball_writes_file_and_returns_hash(tmp_path: Path) -> None:
    built = build_pack_tarball(FIXTURES_PACK, tmp_path / "pack.tar.gz")
    assert built.path.is_file()
    assert built.size_bytes > 0
    assert built.hash.startswith("sha256:")
    assert len(built.hash) == len("sha256:") + 64
    assert compute_pack_tarball_hash(built.path) == built.hash


def test_build_pack_tarball_is_byte_deterministic(tmp_path: Path) -> None:
    """Rebuilding from the same source must yield identical bytes.

    Sleeps briefly between builds to ensure mtime-from-wall-clock would
    otherwise differ; the function must explicitly zero those fields.
    """
    a = build_pack_tarball(FIXTURES_PACK, tmp_path / "a.tar.gz")
    time.sleep(0.05)
    b = build_pack_tarball(FIXTURES_PACK, tmp_path / "b.tar.gz")
    assert a.hash == b.hash
    assert a.path.read_bytes() == b.path.read_bytes()


def test_build_pack_tarball_hash_changes_when_any_file_changes(
    tmp_path: Path,
) -> None:
    src = tmp_path / "src"
    shutil.copytree(FIXTURES_PACK, src)
    baseline = build_pack_tarball(src, tmp_path / "baseline.tar.gz")

    # Append a trivial byte to a rule file. The hash MUST change.
    rule = src / "rules" / "iam-no-wildcard-actions.yaml"
    rule.write_text(rule.read_text(encoding="utf-8") + "\n# trailing\n", encoding="utf-8")
    mutated = build_pack_tarball(src, tmp_path / "mutated.tar.gz")
    assert baseline.hash != mutated.hash


def test_build_pack_tarball_missing_manifest_raises(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "rules").mkdir()
    with pytest.raises(PackDistributionError, match="Missing manifest"):
        build_pack_tarball(src, tmp_path / "out.tar.gz")


def test_build_pack_tarball_ignores_hidden_files(tmp_path: Path) -> None:
    src = tmp_path / "src"
    shutil.copytree(FIXTURES_PACK, src)
    baseline = build_pack_tarball(src, tmp_path / "baseline.tar.gz")

    # Hidden file in a layer dir must not change the tarball hash.
    (src / "rules" / ".DS_Store").write_bytes(b"junk")
    with_hidden = build_pack_tarball(src, tmp_path / "with_hidden.tar.gz")
    assert baseline.hash == with_hidden.hash


def test_tar_entries_have_zeroed_metadata(tmp_path: Path) -> None:
    built = build_pack_tarball(FIXTURES_PACK, tmp_path / "pack.tar.gz")
    with tarfile.open(built.path, mode="r:gz") as tf:
        members = tf.getmembers()
    assert members, "Expected at least one tar entry."
    for m in members:
        assert m.mtime == 0, f"{m.name}: mtime={m.mtime}"
        assert m.uid == 0
        assert m.gid == 0
        assert m.uname == ""
        assert m.gname == ""


# ---------------------------------------------------------------------------
# Verify / load
# ---------------------------------------------------------------------------


def test_verify_pack_tarball_ok(tmp_path: Path) -> None:
    built = build_pack_tarball(FIXTURES_PACK, tmp_path / "pack.tar.gz")
    verify_pack_tarball(built.path, built.hash)  # no raise


def test_verify_pack_tarball_mismatch_raises(tmp_path: Path) -> None:
    built = build_pack_tarball(FIXTURES_PACK, tmp_path / "pack.tar.gz")
    bad = "sha256:" + "0" * 64
    with pytest.raises(PackDistributionError, match="hash mismatch"):
        verify_pack_tarball(built.path, bad)


def test_load_pack_from_tarball_roundtrips(tmp_path: Path) -> None:
    built = build_pack_tarball(FIXTURES_PACK, tmp_path / "pack.tar.gz")
    pack, observed_hash = load_pack_from_tarball(built.path, expected_hash=built.hash)
    assert isinstance(pack, Pack)
    assert pack.manifest.id == "soc2-aws-partial"
    assert observed_hash == built.hash


def test_load_pack_from_tarball_without_expected_hash_still_returns_hash(
    tmp_path: Path,
) -> None:
    built = build_pack_tarball(FIXTURES_PACK, tmp_path / "pack.tar.gz")
    pack, observed_hash = load_pack_from_tarball(built.path)
    assert pack.manifest.id == "soc2-aws-partial"
    assert observed_hash == built.hash


def test_load_pack_from_tarball_rejects_bad_hash(tmp_path: Path) -> None:
    built = build_pack_tarball(FIXTURES_PACK, tmp_path / "pack.tar.gz")
    with pytest.raises(PackDistributionError, match="hash mismatch"):
        load_pack_from_tarball(built.path, expected_hash="sha256:" + "0" * 64)


def test_load_pack_from_tarball_detects_tamper(tmp_path: Path) -> None:
    """Flipping a single byte in the gzipped stream must fail hash verify."""
    built = build_pack_tarball(FIXTURES_PACK, tmp_path / "pack.tar.gz")
    data = bytearray(built.path.read_bytes())
    # Flip a byte well inside the compressed payload.
    data[len(data) // 2] ^= 0x01
    tampered = tmp_path / "tampered.tar.gz"
    tampered.write_bytes(bytes(data))
    with pytest.raises(PackDistributionError, match="hash mismatch"):
        load_pack_from_tarball(tampered, expected_hash=built.hash)


# ---------------------------------------------------------------------------
# Security: path traversal in tarballs
# ---------------------------------------------------------------------------


def _make_malicious_tarball(path: Path, arcname: str) -> None:
    """Write a .tar.gz containing a single entry at ``arcname``."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tf:
        info = tarfile.TarInfo(name=arcname)
        info.size = 4
        info.mtime = 0
        tf.addfile(info, io.BytesIO(b"evil"))
    path.write_bytes(gzip.compress(raw.getvalue(), mtime=0))


def test_extract_rejects_absolute_path_entry(tmp_path: Path) -> None:
    bad = tmp_path / "bad.tar.gz"
    _make_malicious_tarball(bad, "/etc/passwd")
    # Compute actual hash so the hash check does not mask the traversal check.
    actual_hash = compute_pack_tarball_hash(bad)
    with pytest.raises(PackDistributionError, match="suspicious"):
        load_pack_from_tarball(bad, expected_hash=actual_hash)


def test_extract_rejects_parent_traversal_entry(tmp_path: Path) -> None:
    bad = tmp_path / "bad.tar.gz"
    _make_malicious_tarball(bad, "../escape.yaml")
    actual_hash = compute_pack_tarball_hash(bad)
    with pytest.raises(PackDistributionError, match="suspicious"):
        load_pack_from_tarball(bad, expected_hash=actual_hash)
