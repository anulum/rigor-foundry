# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the single tracked pin of the Lean release
"""Print the address or the SHA-256 of the Lean release that checks the proofs.

``formal/lean/lean-toolchain`` names the same version for elan. The digest is the one that
GitHub states for the release asset.
"""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from typing import Final

LEAN_VERSION: Final = "4.37.1"
LEAN_URL: Final = (
    "https://github.com/leanprover/lean4/releases/download/"
    f"v{LEAN_VERSION}/lean-{LEAN_VERSION}-linux.tar.zst"
)
LEAN_SHA256: Final = "dd354d8f12414de3ca9c53290c70c38f4272bd6d6c9b659da24fd3438873bea1"


def main(argv: Sequence[str] | None = None) -> int:
    """Print one field of the pin.

    Parameters
    ----------
    argv : Sequence[str] or None
        ``url`` or ``sha256``; ``None`` reads the process arguments.

    Returns
    -------
    int
        Always ``0``; an unknown field is refused by the argument parser.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("field", choices=("url", "sha256"))
    arguments = parser.parse_args(argv)
    print(LEAN_URL if arguments.field == "url" else LEAN_SHA256)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
