# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — pinned lint executable tests
"""Check the installed ShellCheck and Hadolint and the refusal of any other bytes."""

from __future__ import annotations

import dataclasses
import gzip
import hashlib
import io
import stat
import subprocess  # nosec B404
import sys
import tarfile
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS

from tools._repository import ROOT
from tools.lint_executables import (
    ACTIONLINT,
    HADOLINT,
    LYCHEE,
    PINS,
    SHELLCHECK,
    TAPLO,
    VALE,
    ExecutablePin,
    ExecutablePinError,
    default_path,
    main,
    verified_executable,
    verify_installed,
)

_BINARY = b"#!/bin/sh\nexit 0\n"


def _archive(name: str, payload: bytes | None) -> bytes:
    """Return a real gzip-compressed tar with one file, or one directory for ``None``.

    Parameters
    ----------
    name : str
        The member name.
    payload : bytes | None
        The file's bytes, or None for a directory.

    Returns
    -------
    bytes
        The archive.
    """
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as bundle:
        info = tarfile.TarInfo(name)
        if payload is None:
            info.type = tarfile.DIRTYPE
        else:
            info.size = len(payload)
        bundle.addfile(info, io.BytesIO(payload or b""))
    return buffer.getvalue()


def _pin(download: bytes, executable: bytes, member: str | None) -> ExecutablePin:
    """Return a pin over exact test bytes.

    Parameters
    ----------
    download : bytes
        The release file.
    executable : bytes
        The executable's bytes.
    member : str | None
        The archive member, or None for a bare executable.

    Returns
    -------
    ExecutablePin
        The pin.
    """
    return ExecutablePin(
        name="sample",
        version="1.0.0",
        url="https://example.invalid/sample",
        download_digest=hashlib.sha256(download).hexdigest(),
        executable_digest=hashlib.sha256(executable).hexdigest(),
        member=member,
    )


@pytest.mark.parametrize(
    "pin", [ACTIONLINT, SHELLCHECK, HADOLINT, LYCHEE, TAPLO, VALE], ids=lambda pin: pin.name
)
def test_the_environment_holds_the_pinned_release(pin: ExecutablePin) -> None:
    """The installed executable has the pinned digest and reports the pinned version.

    Parameters
    ----------
    pin : ExecutablePin
        The pinned release.
    """
    executable = default_path(pin)
    verify_installed(pin, executable)
    completed = subprocess.run(  # nosec B603
        [str(executable), "--version"],
        check=True,
        capture_output=True,
        shell=False,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )
    assert pin.version in completed.stdout.split()
    assert pin.version in pin.url


def test_an_archived_and_a_bare_executable_are_returned_exactly() -> None:
    """A matching archive yields its member, and a matching bare download yields itself."""
    archive = _archive("sample-1/sample", _BINARY)
    archived = _pin(archive, _BINARY, "sample-1/sample")
    assert verified_executable(archived, archive) == _BINARY
    assert verified_executable(_pin(_BINARY, _BINARY, None), _BINARY) == _BINARY


@pytest.mark.parametrize(
    ("member", "payload", "message"),
    [
        ("other", _BINARY, "archive does not hold sample-1/sample"),
        ("sample-1/sample", None, "archive member is not a file"),
        ("sample-1/sample", b"other bytes", "executable does not match"),
    ],
)
def test_an_archive_without_the_pinned_executable_is_refused(
    member: str, payload: bytes | None, message: str
) -> None:
    """Another member name, a directory and other member bytes are refused.

    Parameters
    ----------
    member : str
        The member the archive holds.
    payload : bytes | None
        The member's bytes, or None for a directory.
    message : str
        Text the refusal must contain.
    """
    archive = _archive(member, payload)
    with pytest.raises(ExecutablePinError, match=message):
        verified_executable(_pin(archive, _BINARY, "sample-1/sample"), archive)


def test_a_compressed_executable_is_returned_decompressed() -> None:
    """One complete gzip stream yields its bytes; other, cut and damaged ones are refused."""
    packed = gzip.compress(_BINARY * 40, mtime=0)
    pin = dataclasses.replace(_pin(packed, _BINARY * 40, None), compressed=True)
    assert verified_executable(pin, packed) == _BINARY * 40
    damaged = packed[:10] + b"\xff" + packed[11:]
    for download in (b"no gzip file", packed[:-9], damaged):
        digest = hashlib.sha256(download).hexdigest()
        with pytest.raises(ExecutablePinError, match="sample download is not a gzip file"):
            verified_executable(dataclasses.replace(pin, download_digest=digest), download)


def test_changed_and_unreadable_downloads_are_refused() -> None:
    """Other download bytes are refused, and so are pinned bytes that are no archive."""
    archive = _archive("sample-1/sample", _BINARY)
    with pytest.raises(ExecutablePinError, match="download does not match"):
        verified_executable(_pin(archive, _BINARY, "sample-1/sample"), archive + b"\0")
    corrupt = b"not an archive"
    with pytest.raises(ExecutablePinError, match="archive does not hold"):
        verified_executable(_pin(corrupt, _BINARY, "sample-1/sample"), corrupt)


def test_an_installed_file_with_other_bytes_is_refused(tmp_path: Path) -> None:
    """The refusal names the file and the release it should be.

    Parameters
    ----------
    tmp_path : Path
        Holds the file.
    """
    executable = tmp_path / "hadolint"
    executable.write_bytes(_BINARY)
    with pytest.raises(ExecutablePinError, match=r"hadolint is not the pinned hadolint 2\."):
        verify_installed(HADOLINT, executable)
    verify_installed(
        dataclasses.replace(HADOLINT, executable_digest=hashlib.sha256(_BINARY).hexdigest()),
        executable,
    )


def test_the_command_prints_addresses_and_installs_only_pinned_bytes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The real Hadolint file is installed owner-only; other or absent bytes are not.

    Parameters
    ----------
    tmp_path : Path
        Where the installs go.
    capsys : pytest.CaptureFixture[str]
        Captures the messages.
    """
    for name, pin in PINS.items():
        assert main(["url", name]) == 0
        assert capsys.readouterr().out == pin.url + "\n"
    completed = subprocess.run(  # nosec B603
        [sys.executable, "-m", "tools.lint_executables", "url", "shellcheck"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )
    assert completed.stdout == SHELLCHECK.url + "\n"
    destination = tmp_path / "bin" / "hadolint"
    download = str(default_path(HADOLINT))
    install = ["install", "hadolint", "--destination", str(destination), "--download"]
    assert main([*install, download]) == 0
    assert f"installed hadolint {HADOLINT.version} at {destination}" in capsys.readouterr().out
    assert stat.S_IMODE(destination.stat().st_mode) == 0o700
    verify_installed(HADOLINT, destination)
    destination.unlink()
    changed = tmp_path / "download"
    changed.write_bytes(_BINARY)
    assert main([*install, str(changed)]) == 1
    assert "hadolint download does not match the pinned digest" in capsys.readouterr().err
    assert main([*install, str(tmp_path / "absent")]) == 1
    assert "No such file" in capsys.readouterr().err
    assert not destination.exists()
