# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — verified CodeQL bundle installer
"""Download one immutable CodeQL bundle after manifest and archive checks."""

from __future__ import annotations

import argparse
import hashlib
import os
import sys
from pathlib import Path

from tools.pinned_download import PinnedAsset, download, fetch

CODEQL_VERSION = "2.27.7"
CODEQL_BUNDLE_NAME = "codeql-bundle-linux64.tar.zst"
CODEQL_CHECKSUM_NAME = f"{CODEQL_BUNDLE_NAME}.checksum.txt"
CODEQL_CHECKSUM_DIGEST = "d93a50f1094c48292640117f3d577daa630970f86e70b1335173e6f970015670"
CODEQL_BUNDLE_DIGEST = "929faa2683c903257ba137f4433611ba7780993fa323286173211949cf6cf29e"
CODEQL_BUNDLE_BYTES = 559_438_629
_BASE_URL = (
    f"https://github.com/github/codeql-action/releases/download/codeql-bundle-v{CODEQL_VERSION}"
)
_CHECKSUM = PinnedAsset("CodeQL checksum document", f"{_BASE_URL}/{CODEQL_CHECKSUM_NAME}", 1024)
_BUNDLE = PinnedAsset(
    "CodeQL bundle",
    f"{_BASE_URL}/{CODEQL_BUNDLE_NAME}",
    CODEQL_BUNDLE_BYTES,
    exact=True,
    timeout=60.0,
)


def verify_checksum_document(payload: bytes) -> None:
    """Verify the exact checksum document and its bundle relation."""
    if hashlib.sha256(payload).hexdigest() != CODEQL_CHECKSUM_DIGEST:
        raise ValueError("CodeQL checksum document digest does not match the release pin")
    expected = f"{CODEQL_BUNDLE_DIGEST}  {CODEQL_BUNDLE_NAME}\n".encode()
    if payload != expected:
        raise ValueError("CodeQL checksum document does not bind the pinned bundle")


def install_codeql_bundle(
    destination: Path,
    *,
    bundle: PinnedAsset = _BUNDLE,
    bundle_digest: str = CODEQL_BUNDLE_DIGEST,
) -> Path:
    """Stream, verify, and atomically install the pinned CodeQL bundle.

    Parameters
    ----------
    destination : Path
        Where the archive is installed; an existing file is replaced.
    bundle : PinnedAsset
        The archive to fetch; the pinned release by default.
    bundle_digest : str
        The SHA-256 that its bytes must have.

    Returns
    -------
    Path
        The absolute path of the installed archive.

    Raises
    ------
    ValueError
        The checksum document or the archive has other bytes than its pin.
    """
    verify_checksum_document(fetch(_CHECKSUM))
    destination = destination.absolute()
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(f".{destination.name}.verified-new")
    descriptor: int | None = None
    try:
        descriptor = os.open(
            temporary,
            os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0),
            0o600,
        )
        with os.fdopen(descriptor, "w+b", closefd=False) as handle:
            download(bundle, handle)
            handle.flush()
            os.fsync(handle.fileno())
            handle.seek(0)
            digest = hashlib.file_digest(handle, "sha256").hexdigest()
        if digest != bundle_digest:
            raise ValueError("CodeQL bundle digest does not match the release pin")
        os.close(descriptor)
        descriptor = None
        os.replace(temporary, destination)
    except Exception:
        if descriptor is not None:
            os.close(descriptor)
        temporary.unlink(missing_ok=True)
        raise
    return destination


def main(argv: list[str] | None = None) -> int:
    """Install the pinned Linux x86-64 CodeQL bundle archive."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--destination",
        type=Path,
        default=Path(sys.prefix) / CODEQL_BUNDLE_NAME,
    )
    arguments = parser.parse_args(argv)
    installed = install_codeql_bundle(arguments.destination)
    print(f"installed CodeQL bundle {CODEQL_VERSION} at {installed}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
