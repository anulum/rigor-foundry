# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — verified Ubuntu Bubblewrap package installer
"""Download the exact Ubuntu Bubblewrap package after a byte-level identity check."""

from __future__ import annotations

import argparse
import hashlib
import os
import sys
from pathlib import Path

from tools.pinned_download import PinnedAsset, fetch

BUBBLEWRAP_VERSION = "0.9.0-1ubuntu0.3"
BUBBLEWRAP_PACKAGE_NAME = f"bubblewrap_{BUBBLEWRAP_VERSION}_amd64.deb"
BUBBLEWRAP_PACKAGE_BYTES = 50_436
BUBBLEWRAP_PACKAGE_DIGEST = "2461f1beee9cb04c8942739fe1a2b37e7b7c2a3d518f0779dc75f9245baa3094"
BUBBLEWRAP_EXECUTABLE_DIGEST = "e318903862396f96de3df57264e0158682b952fd3fb53ac23d876413e7b30f71"
_PACKAGE_URL = (
    f"https://security.ubuntu.com/ubuntu/pool/main/b/bubblewrap/{BUBBLEWRAP_PACKAGE_NAME}"
)
_PACKAGE = PinnedAsset(
    "Bubblewrap package",
    _PACKAGE_URL,
    BUBBLEWRAP_PACKAGE_BYTES,
    hosts=frozenset({"security.ubuntu.com"}),
    exact=True,
)


def verify_bubblewrap_package(payload: bytes) -> None:
    """Verify the exact package size and SHA-256 identity."""
    if len(payload) != BUBBLEWRAP_PACKAGE_BYTES:
        raise ValueError("Bubblewrap package size does not match the release pin")
    if hashlib.sha256(payload).hexdigest() != BUBBLEWRAP_PACKAGE_DIGEST:
        raise ValueError("Bubblewrap package digest does not match the release pin")


def install_bubblewrap_package(destination: Path) -> Path:
    """Download, verify, and atomically retain the package for ``dpkg -i``."""
    payload = fetch(_PACKAGE)
    verify_bubblewrap_package(payload)
    destination = destination.absolute()
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(f".{destination.name}.verified-new")
    descriptor: int | None = None
    try:
        descriptor = os.open(
            temporary,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0),
            0o600,
        )
        with os.fdopen(descriptor, "wb", closefd=False) as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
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
    """Retain the verified package at an explicit destination."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--destination",
        type=Path,
        default=Path(sys.prefix) / BUBBLEWRAP_PACKAGE_NAME,
    )
    arguments = parser.parse_args(argv)
    installed = install_bubblewrap_package(arguments.destination)
    print(f"verified Bubblewrap {BUBBLEWRAP_VERSION} package at {installed}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
