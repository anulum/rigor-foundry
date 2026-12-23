# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — verified Trivy installer
"""Install one immutable Trivy release after document, archive and binary checks."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import stat
import sys
import tarfile
from dataclasses import dataclass
from pathlib import Path
from typing import Final, cast

if not __package__:
    # Started as a script by its path: the checkout is not on the import path.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.pinned_download import PinnedAsset, fetch

TRIVY_VERSION = "0.77.0"
TRIVY_ARCHIVE_NAME = f"trivy_{TRIVY_VERSION}_Linux-64bit.tar.gz"
TRIVY_CHECKSUM_NAME = f"trivy_{TRIVY_VERSION}_checksums.txt"
TRIVY_CHECKSUM_DIGEST = "8bae635124385ea8e63dfbf5308ea30df8de6326a01be38368360b67de65977a"
TRIVY_ARCHIVE_DIGEST = "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6"
TRIVY_BINARY_DIGEST = "ced1c210b96d6c27142c6d08b2abcd5a818cc3248c9d98deb23e8f93ed39ac37"
_BASE_URL = f"https://github.com/aquasecurity/trivy/releases/download/v{TRIVY_VERSION}"
_CHECKSUMS = PinnedAsset("Trivy checksum list", f"{_BASE_URL}/{TRIVY_CHECKSUM_NAME}", 16 * 1024)
_ARCHIVE = PinnedAsset(
    "Trivy release archive", f"{_BASE_URL}/{TRIVY_ARCHIVE_NAME}", 64 * 1024 * 1024
)


_MAX_PIN_FILE_BYTES = 4096
_DIGEST = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class TrivyPins:
    """The SHA-256 digests a Trivy release must match.

    Parameters
    ----------
    checksum_digest : str
        The release's checksum document.
    archive_digest : str
        The Linux x86-64 archive the document binds.
    binary_digest : str
        The ``trivy`` executable inside that archive.
    """

    checksum_digest: str
    archive_digest: str
    binary_digest: str

    @classmethod
    def from_file(cls, path: Path) -> TrivyPins:
        """Read pins from a JSON object that names exactly the three digests.

        Parameters
        ----------
        path : Path
            A file of at most 4 KiB holding ``checksum_sha256``, ``archive_sha256``
            and ``binary_sha256`` as lower-case SHA-256 hex digests.

        Returns
        -------
        TrivyPins
            The pins the file names.

        Raises
        ------
        ValueError
            The file is too large, not JSON, or does not name exactly the three digests.
        """
        payload = path.read_bytes()
        if len(payload) > _MAX_PIN_FILE_BYTES:
            raise ValueError("Trivy pin file exceeds its byte bound")
        try:
            data = json.loads(payload)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("Trivy pin file is not JSON") from exc
        names = ("checksum_sha256", "archive_sha256", "binary_sha256")
        if (
            not isinstance(data, dict)
            or set(data) != set(names)
            or not all(
                isinstance(data[name], str) and _DIGEST.fullmatch(data[name]) for name in names
            )
        ):
            raise ValueError("Trivy pin file must name exactly the three SHA-256 digests")
        return cls(data["checksum_sha256"], data["archive_sha256"], data["binary_sha256"])


# The release this repository installs.
PINNED_RELEASE: Final = TrivyPins(TRIVY_CHECKSUM_DIGEST, TRIVY_ARCHIVE_DIGEST, TRIVY_BINARY_DIGEST)


def _sha256(payload: bytes) -> str:
    """Return the lowercase SHA-256 digest for exact bytes."""
    return hashlib.sha256(payload).hexdigest()


def verify_release_payloads(
    checksums: bytes, archive: bytes, pins: TrivyPins = PINNED_RELEASE
) -> None:
    """Verify the pinned checksum document and Linux archive identities."""
    if _sha256(checksums) != pins.checksum_digest:
        raise ValueError("Trivy checksum document digest does not match the release pin")
    if _sha256(archive) != pins.archive_digest:
        raise ValueError("Trivy archive digest does not match the release pin")
    try:
        lines = checksums.decode("utf-8").splitlines()
    except UnicodeDecodeError as exc:
        raise ValueError("Trivy checksum document is not UTF-8") from exc
    matches = [line.split() for line in lines if line.endswith(f"  {TRIVY_ARCHIVE_NAME}")]
    if matches != [[pins.archive_digest, TRIVY_ARCHIVE_NAME]]:
        raise ValueError("Trivy checksum document does not bind the pinned archive")


def _binary_from_archive(archive: bytes, pins: TrivyPins) -> bytes:
    """Return the sole regular ``trivy`` binary from a verified tar archive."""
    try:
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as bundle:
            members = [member for member in bundle.getmembers() if member.name == "trivy"]
            if len(members) != 1:
                raise ValueError("Trivy archive does not contain exactly one binary")
            member = members[0]
            if not member.isfile() or member.size <= 0 or member.size > 256 * 1024 * 1024:
                raise ValueError("Trivy archive binary metadata is invalid")
            # Regular members return BufferedReader; truncated data raises ReadError.
            # https://docs.python.org/3/library/tarfile.html#tarfile.TarFile.extractfile
            handle = cast("io.BufferedReader", bundle.extractfile(member))
            with handle:
                binary = handle.read(member.size)
    except (OSError, tarfile.TarError) as exc:
        raise ValueError("Trivy release archive is invalid") from exc
    if _sha256(binary) != pins.binary_digest:
        raise ValueError("Trivy archive binary digest does not match the release pin")
    return binary


def install_trivy(destination: Path, pins: TrivyPins = PINNED_RELEASE) -> Path:
    """Download, verify, and atomically install the pinned Trivy executable.

    Parameters
    ----------
    destination : Path
        Managed executable path; an existing temporary file is preserved.
    pins : TrivyPins
        The digests the release must match; the repository's pins by default.

    Returns
    -------
    Path
        Absolute path to the verified, owner-executable binary.

    Raises
    ------
    OSError
        The temporary file cannot be created, written or atomically installed.
    RuntimeError
        The bounded HTTPS download cannot complete at a trusted host.
    ValueError
        The release payload, archive member or executable fails verification.
    """
    checksums = fetch(_CHECKSUMS)
    archive = fetch(_ARCHIVE)
    verify_release_payloads(checksums, archive, pins)
    binary = _binary_from_archive(archive, pins)
    destination = destination.absolute()
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(f".{destination.name}.verified-new")
    descriptor: int | None = None
    created = False
    try:
        descriptor = os.open(
            temporary,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0),
            0o700,
        )
        created = True
        with os.fdopen(descriptor, "wb", closefd=False) as handle:
            handle.write(binary)
            handle.flush()
            os.fsync(handle.fileno())
        os.close(descriptor)
        descriptor = None
        temporary.chmod(stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
        os.replace(temporary, destination)
    except Exception:
        if descriptor is not None:
            os.close(descriptor)
        if created:
            temporary.unlink(missing_ok=True)
        raise
    return destination


def main(argv: list[str] | None = None) -> int:
    """Install the pinned Linux x86-64 binary into the active environment."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--destination",
        type=Path,
        default=Path(sys.prefix) / "bin" / "trivy",
    )
    parser.add_argument(
        "--pins",
        type=Path,
        help="JSON file naming checksum_sha256, archive_sha256 and binary_sha256",
    )
    args = parser.parse_args(argv)
    pins = PINNED_RELEASE if args.pins is None else TrivyPins.from_file(args.pins)
    installed = install_trivy(args.destination, pins)
    print(f"installed Trivy {TRIVY_VERSION} at {installed}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
