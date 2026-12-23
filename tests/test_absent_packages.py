# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests for the absent-package child interpreter
"""The child built by ``absent_packages`` lacks only the packages it leaves out."""

from __future__ import annotations

import subprocess
from pathlib import Path

from absent_packages import command_without
from hang_guard import HANG_GUARD_SECONDS

import rigor_foundry

# Reports whether the left-out and a kept package import, and where the package under test is.
_REPORT = """
import importlib.util
import rigor_foundry
print(
    importlib.util.find_spec("tree_sitter") is None,
    importlib.util.find_spec("cryptography") is not None,
    rigor_foundry.__file__,
)
"""


def test_the_child_lacks_only_the_left_out_packages(tmp_path: Path) -> None:
    """``tree_sitter`` is absent, ``cryptography`` is present, the package is this one."""
    completed = subprocess.run(
        command_without(("tree_sitter",), tmp_path / "child", _REPORT),
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    absent, present, package = completed.stdout.splitlines()[-1].split(" ", 2)
    assert (absent, present) == ("True", "True")
    assert Path(package).resolve() == Path(rigor_foundry.__file__).resolve()
