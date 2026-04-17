"""Pack distribution: deterministic tarball packaging + verification (§6.9).

A pack is distributed as a content-addressable ``.tar.gz``. The hash is
the sha256 of the tarball bytes. Jobs reference that hash in their
``standards_pack.hash`` field; the runner verifies the hash after
download before loading the pack.

Tarball determinism rules:

- Entries are emitted in sorted path order.
- Per-entry ``mtime``, ``uid``, ``gid``, ``uname``, ``gname`` are zeroed.
- File mode is ``0o644``; directory mode is ``0o755``.
- Tar format is USTAR (no PAX extended headers).
- gzip header ``mtime`` is zero.

With these rules, two invocations of :func:`build_pack_tarball` against
the same directory produce byte-identical output, and therefore an
identical sha256.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import shutil
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path

from alz_schemas.pack import Pack, PackLoadError, load_pack

__all__ = [
    "BuiltPack",
    "build_pack_tarball",
    "compute_pack_tarball_hash",
    "extract_pack_tarball",
    "load_pack_from_tarball",
    "verify_pack_tarball",
]


@dataclass(frozen=True)
class BuiltPack:
    """Result of :func:`build_pack_tarball`."""

    path: Path
    hash: str
    size_bytes: int


class PackDistributionError(Exception):
    """Raised on tarball integrity, packaging, or hash-verification failure."""


# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------


_PACK_LAYER_DIRS = ("controls", "rules", "modules", "evidence", "intents")


def _iter_pack_files(pack_dir: Path) -> list[Path]:
    """Return every file that belongs in the tarball, in sorted order.

    Included:
      - ``pack.yaml``
      - ``<layer>/*.yaml`` for each of the five layer directories
    Excluded: hidden files (``.`` prefix), non-YAML files.
    """
    paths: list[Path] = []

    manifest = pack_dir / "pack.yaml"
    if not manifest.is_file():
        raise PackDistributionError(f"Missing manifest: {manifest}")
    paths.append(manifest)

    for layer in _PACK_LAYER_DIRS:
        layer_dir = pack_dir / layer
        if not layer_dir.is_dir():
            continue
        for p in sorted(layer_dir.glob("*.yaml")):
            if p.name.startswith("."):
                continue
            if not p.is_file():
                continue
            paths.append(p)

    return sorted(paths, key=lambda p: p.relative_to(pack_dir).as_posix())


def _make_tarinfo(arcname: str, size: int, is_dir: bool = False) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name=arcname)
    info.size = 0 if is_dir else size
    info.mtime = 0
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    info.mode = 0o755 if is_dir else 0o644
    info.type = tarfile.DIRTYPE if is_dir else tarfile.REGTYPE
    return info


def _build_tar_bytes(pack_dir: Path) -> bytes:
    """Build the uncompressed tar payload as bytes, deterministically."""
    pack_dir = pack_dir.resolve()
    files = _iter_pack_files(pack_dir)

    # Emit directory entries for each distinct directory so the tarball is
    # structurally complete when extracted even without --preserve.
    dirs: set[str] = set()
    for f in files:
        rel = f.relative_to(pack_dir).as_posix()
        parent = rel.rsplit("/", 1)[0] if "/" in rel else ""
        if parent:
            dirs.add(parent)

    buf = io.BytesIO()
    with tarfile.open(
        fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT
    ) as tf:
        for d in sorted(dirs):
            tf.addfile(_make_tarinfo(d + "/", size=0, is_dir=True))
        for f in files:
            data = f.read_bytes()
            arcname = f.relative_to(pack_dir).as_posix()
            info = _make_tarinfo(arcname, size=len(data), is_dir=False)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _gzip_bytes_deterministic(data: bytes) -> bytes:
    """Gzip with mtime=0 and no filename in the header."""
    buf = io.BytesIO()
    # filename="" + mtime=0 -> no FNAME header byte, no mtime bytes set.
    with gzip.GzipFile(
        filename="", mode="wb", fileobj=buf, mtime=0, compresslevel=6
    ) as gz:
        gz.write(data)
    return buf.getvalue()


def build_pack_tarball(pack_dir: Path, out_path: Path) -> BuiltPack:
    """Build a deterministic ``.tar.gz`` for the pack directory.

    Raises :class:`PackDistributionError` if the pack directory is missing
    a manifest. Does NOT run full pack validation; callers who want that
    should call :func:`alz_schemas.pack.load_pack` beforehand.
    """
    pack_dir = Path(pack_dir)
    out_path = Path(out_path)

    tar_bytes = _build_tar_bytes(pack_dir)
    gz_bytes = _gzip_bytes_deterministic(tar_bytes)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(gz_bytes)

    digest = hashlib.sha256(gz_bytes).hexdigest()
    return BuiltPack(
        path=out_path, hash=f"sha256:{digest}", size_bytes=len(gz_bytes)
    )


def compute_pack_tarball_hash(tarball: Path) -> str:
    """Return ``sha256:<hex>`` of the tarball file bytes."""
    data = Path(tarball).read_bytes()
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


# ---------------------------------------------------------------------------
# Verify / extract / load
# ---------------------------------------------------------------------------


def verify_pack_tarball(tarball: Path, expected_hash: str) -> None:
    """Raise :class:`PackDistributionError` if the tarball's hash does not match."""
    actual = compute_pack_tarball_hash(tarball)
    if actual != expected_hash:
        raise PackDistributionError(
            f"Pack tarball hash mismatch: expected {expected_hash}, got {actual}."
        )


def _safe_extract(tf: tarfile.TarFile, dest: Path) -> None:
    """Extract guarded against path traversal ('Zip Slip')."""
    dest = dest.resolve()
    for member in tf.getmembers():
        # Reject absolute paths and traversal.
        name = member.name
        if name.startswith("/") or ".." in Path(name).parts:
            raise PackDistributionError(
                f"Refusing to extract suspicious tar entry: {name!r}"
            )
        # Reject special file types.
        if not (member.isreg() or member.isdir()):
            raise PackDistributionError(
                f"Refusing to extract non-regular entry {name!r} "
                f"(type={member.type!r})."
            )
        target = (dest / name).resolve()
        if not str(target).startswith(str(dest)):
            raise PackDistributionError(
                f"Refusing to extract entry outside destination: {name!r}"
            )
    # filter="data" is the secure default in Python 3.12+: rejects device
    # files, symlinks escaping the tree, and absolute paths. We also did our
    # own traversal check above.
    tf.extractall(dest, filter="data")


def extract_pack_tarball(tarball: Path, dest_dir: Path) -> Path:
    """Extract a pack tarball into ``dest_dir`` and return the resulting pack dir."""
    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tarball, mode="r:gz") as tf:
        _safe_extract(tf, dest_dir)
    return dest_dir


def load_pack_from_tarball(
    tarball: Path, expected_hash: str | None = None
) -> tuple[Pack, str]:
    """Verify, extract, and load a pack from a tarball.

    Returns ``(pack, hash)`` where ``hash`` is the tarball's sha256. If
    ``expected_hash`` is provided, a mismatch raises
    :class:`PackDistributionError` *before* extraction is attempted.
    """
    tarball = Path(tarball)
    actual_hash = compute_pack_tarball_hash(tarball)
    if expected_hash is not None and actual_hash != expected_hash:
        raise PackDistributionError(
            f"Pack tarball hash mismatch: expected {expected_hash}, got {actual_hash}."
        )

    tmp_root = Path(tempfile.mkdtemp(prefix="alz-pack-"))
    try:
        extract_pack_tarball(tarball, tmp_root)
        try:
            pack = load_pack(tmp_root)
        except PackLoadError:
            raise
        return pack, actual_hash
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)
