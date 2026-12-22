# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — spelling check with the pinned Typos release
"""Check the repository's spelling with the pinned Typos release.

The hosted quality job runs Typos on every push. The local preflight runs this
command, so a finding stops the push instead of the hosted job. Only the executable
that ``tools.install_typos`` installs is run. Typos reads ``_typos.toml`` and skips
what Git ignores.
"""

from __future__ import annotations

import hashlib
import subprocess
import sys
from pathlib import Path

from tools._repository import ROOT
from tools.install_typos import TYPOS_BINARY_DIGEST, TYPOS_VERSION


def main(root: Path = ROOT, executable: Path | None = None) -> int:
    """Run the pinned Typos over a directory.

    Parameters
    ----------
    root : Path
        The directory to check, which holds ``_typos.toml``.
    executable : Path | None
        The Typos executable. None selects the one in the running environment.

    Returns
    -------
    int
        The status of Typos, which is 0 without a finding; 1 when the executable is
        missing or is not the pinned one.
    """
    program = Path(sys.prefix) / "bin" / "typos" if executable is None else executable
    try:
        digest = hashlib.sha256(program.read_bytes()).hexdigest()
    except OSError:
        digest = ""
    if digest != TYPOS_BINARY_DIGEST:
        print(
            f"Typos {TYPOS_VERSION} is not installed at {program}; "
            "run python -m tools.install_typos",
            file=sys.stderr,
        )
        return 1
    return subprocess.run([str(program)], cwd=root, check=False).returncode  # nosec B603


if __name__ == "__main__":
    raise SystemExit(main())
