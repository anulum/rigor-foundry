# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — pinned linter executables
"""Pin Actionlint, ShellCheck, Hadolint, Lychee, Taplo and Vale, and axe-core for the browser.

The caller downloads the release file with ``curl`` from the address ``url`` prints.
``install`` accepts only the pinned bytes: it checks the download's SHA-256, takes the
executable out of the archive where there is one, checks the executable's SHA-256 and
writes it owner-only. Nothing here opens a network connection.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import sys
import tarfile
import zlib
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from tools.install_cue import write_executable


@dataclass(frozen=True)
class ExecutablePin:
    """One Linux x86-64 executable or one script, fixed by release address and digests."""

    name: str
    version: str
    url: str
    download_digest: str
    executable_digest: str
    member: str | None = None
    compressed: bool = False


ACTIONLINT: Final = ExecutablePin(
    name="actionlint",
    version="1.7.12",
    url=(
        "https://github.com/rhysd/actionlint/releases/download/v1.7.12/"
        "actionlint_1.7.12_linux_amd64.tar.gz"
    ),
    download_digest="8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8",
    executable_digest="c872d6db8c6bf83a8eaa704fc93999f027d55dffbc63b8a6abdccb47df5f4cd4",
    member="actionlint",
)
SHELLCHECK: Final = ExecutablePin(
    name="shellcheck",
    version="0.12.0",
    url=(
        "https://github.com/koalaman/shellcheck/releases/download/v0.12.0/"
        "shellcheck-v0.12.0.linux.x86_64.tar.gz"
    ),
    download_digest="11b3672390576d2dc9d7172d52d51a90f917100b07e0f840a1a96bcc6bc9294e",
    executable_digest="2e1c33d3178d2638978618a20bdb9d0dc099899d2570d91a6f5cc37224aece46",
    member="shellcheck-v0.12.0/shellcheck",
)
HADOLINT: Final = ExecutablePin(
    name="hadolint",
    version="2.17.0",
    url=("https://github.com/hadolint/hadolint/releases/download/v2.17.0/hadolint-linux-x86_64"),
    download_digest="f6b18723466c74b16396a3d9a7018a7822592978a7246ddb6f4e2de1357706b3",
    executable_digest="f6b18723466c74b16396a3d9a7018a7822592978a7246ddb6f4e2de1357706b3",
)
LYCHEE: Final = ExecutablePin(
    name="lychee",
    version="0.24.2",
    url=(
        "https://github.com/lycheeverse/lychee/releases/download/lychee-v0.24.2/"
        "lychee-x86_64-unknown-linux-musl.tar.gz"
    ),
    download_digest="73657a111819a30c47c08352896796f23d64e4eb2b3ed39b6d32149241566fc5",
    executable_digest="5c44b077feb43359fb7ad0fd60452e33e1ed8a7bfdbfe6fdad029a020252943b",
    member="lychee-x86_64-unknown-linux-musl/lychee",
)
VALE: Final = ExecutablePin(
    name="vale",
    version="3.30.0",
    url=(
        "https://github.com/vale-cli/vale/releases/download/v3.30.0/"
        "vale_3.30.0_Linux_64-bit.tar.gz"
    ),
    download_digest="7405d6da97dc2484650a96fefad003f844ff968def2d7a816e6953f001ab4819",
    executable_digest="822f87851b183dbc2734cae16ad12df02a4277cf67d1175b7b198d2960531629",
    member="vale",
)
AXE: Final = ExecutablePin(
    name="axe.min.js",
    version="4.14.1",
    url="https://registry.npmjs.org/axe-core/-/axe-core-4.14.1.tgz",
    download_digest="e6b0ce02b84d892e2e33e403485e7f3d6c29e2be6df65daf44d89ba564139745",
    executable_digest="29348999450cdf2849a8e70b7912fc2da85a849da39c0d0d5394f51d4a9ed95c",
    member="package/axe.min.js",
)
# GitHub publishes the digests of the five release files before axe-core. The Taplo release has no
# published digest, checksum file, signature or attestation, so this pin is trust on first
# use: it proves that the file has not changed since, not who published it.
TAPLO: Final = ExecutablePin(
    name="taplo",
    version="0.10.0",
    url="https://github.com/tamasfe/taplo/releases/download/0.10.0/taplo-linux-x86_64.gz",
    download_digest="8fe196b894ccf9072f98d4e1013a180306e17d244830b03986ee5e8eabeb6156",
    executable_digest="dad2faf6377d2daa4f4fabf459fe7ccfb98a5448f0d4bca8270ca9acb0409bfe",
    compressed=True,
)
PINS: Final = {
    pin.name: pin for pin in (ACTIONLINT, SHELLCHECK, HADOLINT, LYCHEE, TAPLO, VALE, AXE)
}


class ExecutablePinError(ValueError):
    """The bytes are not the pinned release."""


def default_path(pin: ExecutablePin) -> Path:
    """Return where the executable is installed in the running environment.

    Parameters
    ----------
    pin : ExecutablePin
        The pinned release.

    Returns
    -------
    Path
        The executable's path beside the interpreter's other commands.
    """
    return Path(sys.prefix) / "bin" / pin.name


def verified_executable(pin: ExecutablePin, download: bytes) -> bytes:
    """Return the executable's bytes from a release file that matches the pin.

    Parameters
    ----------
    pin : ExecutablePin
        The pinned release.
    download : bytes
        The downloaded release file.

    Returns
    -------
    bytes
        The executable, which has the pinned digest.

    Raises
    ------
    ExecutablePinError
        When the download or the executable has another digest, or the archive
        cannot be read or lacks the executable.
    """
    if hashlib.sha256(download).hexdigest() != pin.download_digest:
        raise ExecutablePinError(f"{pin.name} download does not match the pinned digest")
    executable = download
    if pin.member is not None:
        executable = _member(pin, pin.member, download)
    elif pin.compressed:
        executable = _decompressed(pin, download)
    if hashlib.sha256(executable).hexdigest() != pin.executable_digest:
        raise ExecutablePinError(f"{pin.name} executable does not match the pinned digest")
    return executable


def _member(pin: ExecutablePin, member: str, archive: bytes) -> bytes:
    """Return the bytes of one regular archive member.

    Parameters
    ----------
    pin : ExecutablePin
        The pinned release, named in a refusal.
    member : str
        The exact member name.
    archive : bytes
        The gzip-compressed tar archive.

    Returns
    -------
    bytes
        The member's bytes.

    Raises
    ------
    ExecutablePinError
        When the archive cannot be read or the member is absent or not a file.
    """
    try:
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as bundle:
            handle = bundle.extractfile(member)
            if handle is None:
                raise ExecutablePinError(f"{pin.name} archive member is not a file")
            return handle.read()
    except (KeyError, OSError, tarfile.TarError) as error:
        raise ExecutablePinError(f"{pin.name} archive does not hold {member}") from error


def _decompressed(pin: ExecutablePin, download: bytes) -> bytes:
    """Return the bytes of a gzip-compressed executable.

    Parameters
    ----------
    pin : ExecutablePin
        The pinned release, named in a refusal.
    download : bytes
        The compressed file.

    Returns
    -------
    bytes
        The decompressed bytes.

    Raises
    ------
    ExecutablePinError
        When the file is not one complete gzip stream.
    """
    try:
        return gzip.decompress(download)
    except (EOFError, OSError, zlib.error) as error:
        raise ExecutablePinError(f"{pin.name} download is not a gzip file") from error


def verify_installed(pin: ExecutablePin, executable: Path) -> None:
    """Refuse an installed executable that is not the pinned one.

    Parameters
    ----------
    pin : ExecutablePin
        The pinned release.
    executable : Path
        The installed file.

    Raises
    ------
    ExecutablePinError
        When the file has another digest.
    """
    if hashlib.sha256(executable.read_bytes()).hexdigest() != pin.executable_digest:
        raise ExecutablePinError(f"{executable} is not the pinned {pin.name} {pin.version}")


def main(argv: Sequence[str] | None = None) -> int:
    """Print a release address, or install a downloaded release.

    Parameters
    ----------
    argv : Sequence[str] | None
        ``url NAME`` or ``install NAME --download FILE [--destination FILE]``;
        None reads the process arguments.

    Returns
    -------
    int
        0 when the address was printed or the executable installed, 1 on refusal.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("url").add_argument("name", choices=sorted(PINS))
    install = commands.add_parser("install")
    install.add_argument("name", choices=sorted(PINS))
    install.add_argument("--download", type=Path, required=True)
    install.add_argument("--destination", type=Path, default=None)
    arguments = parser.parse_args(argv)
    pin = PINS[arguments.name]
    if arguments.command == "url":
        print(pin.url)
        return 0
    destination = arguments.destination or default_path(pin)
    try:
        installed = write_executable(
            destination, verified_executable(pin, arguments.download.read_bytes())
        )
    except (OSError, ExecutablePinError) as error:
        print(error, file=sys.stderr)
        return 1
    print(f"installed {pin.name} {pin.version} at {installed}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
