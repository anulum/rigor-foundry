# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — copies of the release metadata for tests
"""Copy the maintained metadata at one fixed version, so a release changes no test."""

from __future__ import annotations

import shutil
import tomllib
from collections.abc import Iterable
from pathlib import Path
from typing import Final

from tools._repository import ROOT

CURRENT_VERSION: Final[str] = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))[
    "project"
]["version"]
COPIED_VERSION: Final = "1.0.0"
"""The version that every copy declares, whatever the repository declares now."""
_DECLARATIONS: Final = {
    ".zenodo.json": '"version": "{}"',
    "CITATION.cff": "\nversion: {}",
    "codemeta.json": '"version": "{}"',
    "pyproject.toml": '\nversion = "{}"',
    "src/rigor_foundry/version.py": '\n__version__ = "{}"',
}


def copy_metadata(destination: Path, names: Iterable[str]) -> None:
    """Copy files of this repository and give each version declaration the fixed version.

    Parameters
    ----------
    destination : Path
        The root of the copy.
    names : Iterable[str]
        The files, relative to the root of the repository.
    """
    for name in names:
        target = destination / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / name, target)
        if name in _DECLARATIONS:
            text = target.read_text(encoding="utf-8")
            declared = _DECLARATIONS[name].format(CURRENT_VERSION)
            assert text.count(declared) == 1
            fixed = _DECLARATIONS[name].format(COPIED_VERSION)
            target.write_text(text.replace(declared, fixed), encoding="utf-8")
