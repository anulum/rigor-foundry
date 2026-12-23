# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — verified CUE installer
"""Install one immutable CUE release after archive and binary digest checks."""

from __future__ import annotations

import argparse
import hashlib
import io
import os
import stat
import sys
import tarfile
from pathlib import Path, PurePosixPath

from tools.pinned_download import PinnedAsset, fetch

CUE_VERSION = "0.18.1"
CUE_ARCHIVE_NAME = f"cue_v{CUE_VERSION}_linux_amd64.tar.gz"
CUE_ARCHIVE_DIGEST = "94ea726212617b7bcfaca76d93f4750828c5f4998e52f787d04f14ac159dde39"
CUE_BINARY_DIGEST = "6b079165a63d3ec7f26ad2d15e5a416896c76c97e186420d9636f7c05df34930"
_ARCHIVE_URL = (
    f"https://github.com/cue-lang/cue/releases/download/v{CUE_VERSION}/{CUE_ARCHIVE_NAME}"
)
_ARCHIVE = PinnedAsset("CUE release archive", _ARCHIVE_URL, 16 * 1024 * 1024)
_MAX_BINARY_BYTES = 48 * 1024 * 1024


def _sha256(payload: bytes) -> str:
    """Return the lowercase SHA-256 digest of exact bytes.

    Parameters
    ----------
    payload : bytes
        The bytes to digest.

    Returns
    -------
    str
        The hexadecimal digest.
    """
    return hashlib.sha256(payload).hexdigest()


def verified_cue_binary(
    archive: bytes,
    *,
    archive_digest: str = CUE_ARCHIVE_DIGEST,
    binary_digest: str = CUE_BINARY_DIGEST,
    max_binary_bytes: int = _MAX_BINARY_BYTES,
) -> bytes:
    """Return the exact digest-bound executable from a verified archive.

    Parameters
    ----------
    archive : bytes
        The release archive.
    archive_digest : str
        The archive's expected SHA-256; the release pin by default.
    binary_digest : str
        The executable's expected SHA-256; the release pin by default.
    max_binary_bytes : int
        The largest executable accepted.

    Returns
    -------
    bytes
        The executable's bytes.

    Raises
    ------
    ValueError
        When the archive or the executable differs from the release pin, or the
        archive does not hold exactly one regular executable named ``cue``.
    """
    if _sha256(archive) != archive_digest:
        raise ValueError("CUE archive digest does not match the release pin")
    try:
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as bundle:
            members = [
                member
                for member in bundle.getmembers()
                if PurePosixPath(member.name).name == "cue"
            ]
            if len(members) != 1:
                raise ValueError("CUE archive does not contain exactly one executable")
            member = members[0]
            if not member.isfile() or member.size <= 0 or member.size > max_binary_bytes:
                raise ValueError("CUE archive executable metadata is invalid")
            # A regular member always yields a reader; the digest check refuses short reads.
            handle = bundle.extractfile(member)
            binary = handle.read(member.size + 1) if handle is not None else b""
    except (OSError, tarfile.TarError) as exc:
        raise ValueError("CUE release archive is invalid") from exc
    if _sha256(binary) != binary_digest:
        raise ValueError("CUE executable digest does not match the release pin")
    return binary


def install_cue(destination: Path) -> Path:
    """Download, verify and atomically install the pinned CUE executable.

    Parameters
    ----------
    destination : Path
        Where the executable is installed.

    Returns
    -------
    Path
        The absolute path of the installed executable.
    """
    return write_executable(destination, verified_cue_binary(fetch(_ARCHIVE)))


def write_executable(destination: Path, binary: bytes) -> Path:
    """Atomically install verified executable bytes, readable and runnable by the owner only.

    Parameters
    ----------
    destination : Path
        Where the executable is installed; an existing file is replaced.
    binary : bytes
        Verified executable bytes.

    Returns
    -------
    Path
        The absolute path of the installed executable.
    """
    destination = destination.absolute()
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(f".{destination.name}.verified-new")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0)
    try:
        # The file object owns the descriptor, so any failure closes it.
        with os.fdopen(os.open(temporary, flags, 0o700), "wb") as handle:
            handle.write(binary)
            handle.flush()
            os.fsync(handle.fileno())
        temporary.chmod(stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
        os.replace(temporary, destination)
    except Exception:
        # Also clears a stale temporary file left by an interrupted run.
        temporary.unlink(missing_ok=True)
        raise
    return destination


def main(argv: list[str] | None = None) -> int:
    """Install the pinned Linux x86-64 executable.

    Parameters
    ----------
    argv : list[str] | None
        Command-line arguments; None reads the process arguments.

    Returns
    -------
    int
        Always 0; failures raise.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--destination",
        type=Path,
        default=Path(sys.prefix) / "bin" / "cue",
    )
    arguments = parser.parse_args(argv)
    installed = install_cue(arguments.destination)
    print(f"installed CUE {CUE_VERSION} at {installed}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
