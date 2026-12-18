# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — pinned strace for syscall-level race-point tests
"""Retain the pinned Ubuntu strace package, and libunwind8 only where it is missing.

The race-point tests stop a real child at an exact system call with strace.
CI installs strace from Ubuntu's own pool, verified by size and SHA-256, like
Bubblewrap. Its one dependency an image may lack, libunwind8, is pinned the
same way and retained only when ``dpkg-query`` finds it absent; every other
dependency must already be installed, so the pinned set stays closed.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import subprocess  # nosec B404
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import cast
from urllib.parse import urlparse

_ORIGIN = "security.ubuntu.com"
# A fetch that fails in transport is tried again, a few seconds apart, and the
# pinned digest still decides the bytes: three attempts of at most 30 seconds each
# stay well inside the test job's 20 minutes.
_ATTEMPTS = 3
_RETRY_SECONDS = 2.0


@dataclass(frozen=True)
class PackagePin:
    """One Ubuntu package fixed by version, size, digest and installed file."""

    name: str
    version: str
    pool: str
    size: int
    digest: str
    installed_path: str
    installed_digest: str

    @property
    def file_name(self) -> str:
        """Return the package's file name in the Ubuntu pool."""
        return f"{self.name}_{self.version}_amd64.deb"

    @property
    def url(self) -> str:
        """Return the package's address at the Ubuntu Security origin."""
        return f"https://{_ORIGIN}/ubuntu/pool/main/{self.pool}/{self.file_name}"


STRACE = PackagePin(
    name="strace",
    version="6.8-0ubuntu2",
    pool="s/strace",
    size=584_172,
    digest="d588810ae26b06fee6678dc81e5b54f6efcde8e718e4589adb4d11d254b9820b",
    installed_path="/usr/bin/strace",
    installed_digest="28f957c227012de0b18d1bd7fff2d396cb693ea60ed8013be68de071e84b5001",
)
LIBUNWIND = PackagePin(
    name="libunwind8",
    version="1.6.2-3build1.1",
    pool="libu/libunwind",
    size=55_254,
    digest="825cb8724bb6b3389587e30c03ab3381f56a2422cafe3b1945f37e055c65e942",
    installed_path="/usr/lib/x86_64-linux-gnu/libunwind.so.8.0.1",
    installed_digest="28e77a498f2f17f8cb883c91303f9901343ea0d8e34959d138dd462fcc9b201f",
)
# The pinned strace package's dependencies (``Depends: libc6, libunwind8``);
# only libunwind8 may be supplied from a pin.
STRACE_DEPENDENCIES = ("libc6", LIBUNWIND.name)


def verify_package(pin: PackagePin, payload: bytes) -> None:
    """Refuse package bytes that are not exactly the pinned release.

    Parameters
    ----------
    pin : PackagePin
        The release the bytes must be.
    payload : bytes
        The downloaded package.

    Raises
    ------
    ValueError
        The size or the SHA-256 differs from the pin.
    """
    if len(payload) != pin.size:
        raise ValueError(f"{pin.name} package size does not match the release pin")
    if hashlib.sha256(payload).hexdigest() != pin.digest:
        raise ValueError(f"{pin.name} package digest does not match the release pin")


def installed_version(package: str) -> str | None:
    """Return the version dpkg records for an installed package, or None.

    Parameters
    ----------
    package : str
        The Debian package name.

    Returns
    -------
    str | None
        The installed version, or None when dpkg has no installed package.
    """
    completed = subprocess.run(  # nosec B603
        [
            "/usr/bin/dpkg-query",
            "--showformat=${db:Status-Status} ${Version}\\n",
            "--show",
            package,
        ],
        check=False,
        capture_output=True,
        shell=False,
        text=True,
        timeout=10,
    )
    # A multi-arch package has one line per architecture; a package dpkg does
    # not know prints nothing on stdout.
    versions = [
        version
        for status, _, version in (line.partition(" ") for line in completed.stdout.splitlines())
        if status == "installed" and version
    ]
    return next(iter(versions), None)


def packages_to_retain(installed: Mapping[str, str | None]) -> tuple[PackagePin, ...]:
    """Return the pins to install, given what dpkg reports as installed.

    Parameters
    ----------
    installed : Mapping[str, str | None]
        The installed version of each strace dependency, or None when absent.

    Returns
    -------
    tuple[PackagePin, ...]
        Strace, preceded by libunwind8 only when the image lacks it.

    Raises
    ------
    RuntimeError
        A dependency other than libunwind8 is missing, so no pin can close it.
    """
    missing = [name for name in STRACE_DEPENDENCIES if installed.get(name) is None]
    unpinned = [name for name in missing if name != LIBUNWIND.name]
    if unpinned:
        raise RuntimeError(f"strace dependency is missing and not pinned: {', '.join(unpinned)}")
    return (LIBUNWIND, STRACE) if LIBUNWIND.name in missing else (STRACE,)


def _fetch(pin: PackagePin) -> bytes:
    """Fetch the package's bytes from the Ubuntu Security origin once.

    Parameters
    ----------
    pin : PackagePin
        The release to fetch.

    Returns
    -------
    bytes
        The bytes the origin sent, at most one byte more than the pinned size.

    Raises
    ------
    RuntimeError
        The package is redirected elsewhere, or its declared size is not the pin's.
    """
    request = urllib.request.Request(  # nosec B310
        pin.url, headers={"User-Agent": "rigor-foundry-strace-installer/1"}
    )
    with urllib.request.urlopen(request, timeout=30) as response:  # nosec B310
        final = urlparse(response.geturl())
        # Only a man-in-the-middle of the TLS origin reaches this refusal and
        # the size refusal below; no real origin misbehaves on demand, so
        # they stay untested defensive checks, as in install_bubblewrap
        # (CEO §8 note, f636 reading of 59a13bb, 2026-12-17).
        if final.scheme != "https" or final.hostname != _ORIGIN:
            raise RuntimeError(f"{pin.name} package redirected outside Ubuntu Security")
        declared = response.headers.get("Content-Length")
        # Compared as text, so a malformed length is the same final refusal as a wrong one.
        if declared is not None and declared.strip() != str(pin.size):
            raise RuntimeError(f"{pin.name} package declared size does not match the pin")
        return cast(bytes, response.read(pin.size + 1))


def download(pin: PackagePin) -> bytes:
    """Retrieve the exact package from the Ubuntu Security origin.

    A connection that is refused, reset or timed out, and a server error from the
    origin, are tried again up to three attempts in all, with one line on standard
    error per retry. A client error, a redirect, a size or a digest refusal is final.

    Parameters
    ----------
    pin : PackagePin
        The release to fetch.

    Returns
    -------
    bytes
        The verified package.

    Raises
    ------
    RuntimeError
        The package cannot be fetched, or it is redirected elsewhere.
    """
    attempt = 1
    while True:
        try:
            payload = _fetch(pin)
        except urllib.error.HTTPError as exc:
            # HTTPError is a URLError, so it is told apart first. Only the real
            # Ubuntu Security origin answers with an HTTP status; a local proxy
            # cannot, so this arm stays untested (CEO §8 note, f636 ruling on the
            # strace installer retry, 2026-12-18).
            if exc.code < 500 or attempt == _ATTEMPTS:
                raise RuntimeError(f"cannot retrieve pinned {pin.name} package") from exc
        except (OSError, urllib.error.URLError) as exc:
            if attempt == _ATTEMPTS:
                raise RuntimeError(f"cannot retrieve pinned {pin.name} package") from exc
        else:
            verify_package(pin, payload)
            return payload
        print(
            f"retrying the {pin.name} download after a transport failure "
            f"({attempt} of {_ATTEMPTS})",
            file=sys.stderr,
        )
        time.sleep(_RETRY_SECONDS)
        attempt += 1


def retain(pin: PackagePin, payload: bytes, directory: Path) -> Path:
    """Write verified package bytes atomically for ``dpkg -i``.

    Parameters
    ----------
    pin : PackagePin
        The release the bytes are.
    payload : bytes
        The bytes, verified again before they are written.
    directory : Path
        The directory that receives the package.

    Returns
    -------
    Path
        The retained package.
    """
    verify_package(pin, payload)
    directory = directory.absolute()
    directory.mkdir(parents=True, exist_ok=True)
    destination = directory / pin.file_name
    temporary = directory / f".{pin.file_name}.verified-new"
    descriptor = os.open(
        temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0), 0o600
    )
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, destination)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    return destination


def verify_installed(pin: PackagePin, version: str | None) -> None:
    """Refuse an installation whose version or file is not the pinned one.

    Parameters
    ----------
    pin : PackagePin
        The release that must be installed.
    version : str | None
        The version dpkg reports.

    Raises
    ------
    RuntimeError
        The version or the installed file's SHA-256 differs from the pin.
    """
    if version != pin.version:
        raise RuntimeError(f"installed {pin.name} {version} is not the pinned {pin.version}")
    observed = hashlib.sha256(Path(pin.installed_path).read_bytes()).hexdigest()
    if observed != pin.installed_digest:
        raise RuntimeError(f"installed {pin.installed_path} does not match the pinned digest")


def main(argv: list[str] | None = None) -> int:
    """Retain the packages to install, or verify the installation.

    Parameters
    ----------
    argv : list[str] | None
        Command-line arguments.

    Returns
    -------
    int
        Zero on success.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--destination-dir", type=Path)
    action.add_argument("--verify-installed", action="store_true")
    arguments = parser.parse_args(argv)
    if arguments.verify_installed:
        verify_installed(STRACE, installed_version(STRACE.name))
        print(f"verified installed strace {STRACE.version}")
        return 0
    found = {name: installed_version(name) for name in STRACE_DEPENDENCIES}
    for name, version in found.items():
        print(f"found {name} {version}" if version is not None else f"missing {name}")
    for pin in packages_to_retain(found):
        retained = retain(pin, download(pin), arguments.destination_dir)
        print(f"verified {pin.name} {pin.version} package at {retained}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
