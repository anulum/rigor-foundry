# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — The files that a distribution is built from, in a folder of their own
"""Copy the tracked inputs of the package build, so a test never builds in the checkout."""

from __future__ import annotations

import shutil
import subprocess
import tomllib
from pathlib import Path

from hang_guard import HANG_GUARD_SECONDS

ROOT = Path(__file__).resolve().parents[1]


def copy_build_inputs(destination: Path) -> Path:
    """Copy every tracked file that the source distribution includes, and ``.gitignore``.

    Parameters
    ----------
    destination : Path
        New folder for the copy.

    Returns
    -------
    Path
        The folder.
    """
    destination.mkdir(parents=True)
    listed = subprocess.run(
        ["git", "-C", str(ROOT), "ls-files", "-z"],
        capture_output=True,
        check=True,
        timeout=HANG_GUARD_SECONDS,
    ).stdout
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    included = project["tool"]["hatch"]["build"]["targets"]["sdist"]["include"]
    roots = {entry.lstrip("/") for entry in included} | {".gitignore"}
    for relative in map(Path, listed.decode().split("\0")[:-1]):
        if relative.parts[0] in roots:
            (destination / relative).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / relative, destination / relative)
    return destination
