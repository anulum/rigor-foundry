# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the exit status of the checks that a hosted step starts
"""A check started as a program ends with an error when it refuses its input.

A hosted step sees the exit status and nothing else. A check whose program lost the result of
its ``main`` would pass on everything, and the tests that call ``main`` would not notice.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS

from tools._repository import ROOT


@pytest.mark.parametrize(
    ("check", "option", "message"),
    [
        ("check_accessibility", "--axe", "No such file"),
        ("check_api_breaks", "--root", "git"),
        ("check_changelog", "--root", "pyproject.toml"),
        ("check_doc_examples", "--root", "git"),
        ("check_prose", "--vale", "No such file"),
    ],
)
def test_a_refusal_ends_the_program_with_an_error(
    tmp_path: Path, check: str, option: str, message: str
) -> None:
    """Start the check on a folder without its input and read the status and the reason."""
    missing = tmp_path if option == "--root" else tmp_path / "missing"
    completed = subprocess.run(
        [sys.executable, "-m", f"tools.{check}", option, str(missing)],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )
    assert (completed.returncode, completed.stdout) == (1, "")
    assert message in completed.stderr
    assert "Traceback" not in completed.stderr
