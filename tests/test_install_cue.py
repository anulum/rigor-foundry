# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — verified CUE installer tests
"""Check the installed CUE executable and the installer's fail-closed digest checks."""

from __future__ import annotations

import hashlib
import io
import os
import stat
import subprocess  # nosec B404
import sys
import tarfile
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS

from tools.install_cue import (
    CUE_ARCHIVE_DIGEST,
    CUE_BINARY_DIGEST,
    CUE_VERSION,
    main,
    verified_cue_binary,
    write_executable,
)


def test_active_environment_contains_the_verified_cue_release() -> None:
    """The workflow executable is the pinned binary and is not group-writable."""
    executable = Path(sys.prefix) / "bin" / "cue"
    completed = subprocess.run(  # nosec B603
        [str(executable), "version"],
        check=True,
        capture_output=True,
        shell=False,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )
    metadata = executable.stat(follow_symlinks=False)
    assert completed.stdout.splitlines()[0] == f"cue version v{CUE_VERSION}"
    assert hashlib.sha256(executable.read_bytes()).hexdigest() == CUE_BINARY_DIGEST
    assert stat.S_ISREG(metadata.st_mode)
    assert metadata.st_uid in {0, os.getuid()}
    assert stat.S_IMODE(metadata.st_mode) & (stat.S_IWGRP | stat.S_IWOTH) == 0
    assert len(CUE_ARCHIVE_DIGEST) == 64


def test_cue_installer_cli_and_digest_failure_are_fail_closed(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The public installer documents its destination and rejects unpinned bytes.

    Parameters
    ----------
    capsys : pytest.CaptureFixture[str]
        Captures the help text.
    """
    with pytest.raises(SystemExit) as exit_info:
        main(["--help"])
    assert exit_info.value.code == 0
    assert "--destination" in capsys.readouterr().out
    with pytest.raises(ValueError, match="archive digest"):
        verified_cue_binary(b"untrusted archive")


def _archive(*members: tuple[str, bytes | None]) -> bytes:
    """Return a real gzip-compressed tar of files, and of directories for ``None``.

    Parameters
    ----------
    *members : tuple[str, bytes | None]
        Member names with their bytes, or ``None`` for a directory.

    Returns
    -------
    bytes
        The archive bytes.
    """
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as bundle:
        for name, payload in members:
            info = tarfile.TarInfo(name)
            if payload is None:
                info.type = tarfile.DIRTYPE
                bundle.addfile(info)
            else:
                info.size = len(payload)
                bundle.addfile(info, io.BytesIO(payload))
    return buffer.getvalue()


def _digest(payload: bytes) -> str:
    """Return the SHA-256 of bytes.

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


def test_a_real_archive_with_one_executable_yields_its_bytes() -> None:
    """The single ``cue`` member is returned when both digests match."""
    binary = b"#!/bin/sh\nexit 0\n"
    archive = _archive(("LICENSE", b"licence"), ("cue", binary))
    assert (
        verified_cue_binary(
            archive, archive_digest=_digest(archive), binary_digest=_digest(binary)
        )
        == binary
    )


@pytest.mark.parametrize(
    ("members", "maximum", "message"),
    [
        ((("README.md", b"readme"),), 64, "exactly one executable"),
        ((("cue", b"one"), ("bin/cue", b"two")), 64, "exactly one executable"),
        ((("cue", None),), 64, "metadata is invalid"),
        ((("cue", b""),), 64, "metadata is invalid"),
        ((("cue", b"four"),), 3, "metadata is invalid"),
        ((("cue", b"binary"),), 64, "executable digest"),
    ],
)
def test_a_real_archive_without_exactly_one_pinned_executable_is_refused(
    members: tuple[tuple[str, bytes | None], ...], maximum: int, message: str
) -> None:
    """None, two, a directory, an empty or oversized member, and other bytes are refused.

    Parameters
    ----------
    members : tuple[tuple[str, bytes | None], ...]
        The archive's members.
    maximum : int
        The largest executable accepted.
    message : str
        Text the refusal must contain.
    """
    archive = _archive(*members)
    with pytest.raises(ValueError, match=message):
        verified_cue_binary(
            archive,
            archive_digest=_digest(archive),
            binary_digest="0" * 64,
            max_binary_bytes=maximum,
        )


def test_a_symlink_named_cue_with_a_declared_size_is_refused() -> None:
    """A non-regular member is refused even when its header declares a positive size."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as bundle:
        info = tarfile.TarInfo("cue")
        info.type = tarfile.SYMTYPE
        info.linkname = "elsewhere"
        info.size = 5
        bundle.addfile(info)
    archive = buffer.getvalue()
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as bundle:
        member = bundle.getmember("cue")
        assert (member.isfile(), member.size) == (False, 5)
    with pytest.raises(ValueError, match="metadata is invalid"):
        verified_cue_binary(archive, archive_digest=_digest(archive))


def test_a_corrupt_archive_with_a_matching_digest_is_refused() -> None:
    """Bytes that are not a gzip tar are refused even when their digest is pinned."""
    corrupt = b"not a gzip archive"
    with pytest.raises(ValueError, match="archive is invalid"):
        verified_cue_binary(corrupt, archive_digest=_digest(corrupt))


def test_an_executable_is_written_owner_only_and_replaced_atomically(tmp_path: Path) -> None:
    """A new install is mode 0700, an existing file is replaced, and no temporary file is left.

    Parameters
    ----------
    tmp_path : Path
        Where the executable is installed.
    """
    destination = tmp_path / "bin" / "cue"
    assert write_executable(destination, b"first") == destination
    assert stat.S_IMODE(destination.stat().st_mode) == 0o700
    destination.chmod(0o644)
    write_executable(destination, b"second")
    assert destination.read_bytes() == b"second"
    assert stat.S_IMODE(destination.stat().st_mode) == 0o700
    assert sorted(path.name for path in destination.parent.iterdir()) == ["cue"]


def test_a_failed_install_removes_its_temporary_file(tmp_path: Path) -> None:
    """A replace onto a directory and a stale temporary file both leave nothing behind.

    Parameters
    ----------
    tmp_path : Path
        Where the installs are attempted.
    """
    occupied = tmp_path / "cue"
    occupied.mkdir()
    with pytest.raises(OSError):
        write_executable(occupied, b"binary")
    assert sorted(path.name for path in tmp_path.iterdir()) == ["cue"]
    stale = tmp_path / ".other.verified-new"
    stale.write_bytes(b"left by an interrupted run")
    with pytest.raises(FileExistsError):
        write_executable(tmp_path / "other", b"binary")
    assert not stale.exists()
    write_executable(tmp_path / "other", b"binary")
    assert (tmp_path / "other").read_bytes() == b"binary"
