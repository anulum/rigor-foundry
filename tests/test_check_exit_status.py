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
from tools.lean_release import LEAN_URL


def _program(check: str, *arguments: str) -> subprocess.CompletedProcess[str]:
    """Start the check as a hosted step does."""
    return subprocess.run(
        [sys.executable, "-m", f"tools.{check}", *arguments],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )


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
    completed = _program(check, option, str(missing))
    assert (completed.returncode, completed.stdout) == (1, "")
    assert message in completed.stderr
    assert "Traceback" not in completed.stderr


def test_a_missing_release_folder_ends_the_program_with_an_error(tmp_path: Path) -> None:
    """The release build stops when the files that it describes are not there."""
    moment = "2026-12-21T22:17:22+01:00"
    command = ["--directory", str(tmp_path / "missing"), "--version", "1.2.3"]
    command += ["--repository", "example/rigor", "--timestamp", moment]
    completed = _program("build_release_crate", *command)
    assert (completed.returncode, completed.stdout) == (1, "")
    assert "release description refused: [Errno 2] No such file" in completed.stderr


def test_an_unproved_theorem_ends_the_program_with_an_error(tmp_path: Path) -> None:
    """The proof job stops when Lean names an axiom that is none of the standard ones."""
    (tmp_path / "Axioms.lean").write_text("#print axioms Rigor.A.one\n", encoding="utf-8")
    report = tmp_path / "axioms.txt"
    report.write_text("'Rigor.A.one' depends on axioms: [sorryAx]\n", encoding="utf-8")
    completed = _program("check_lean_axioms", "--report", str(report), "--root", str(tmp_path))
    assert (completed.returncode, completed.stdout) == (1, "")
    assert completed.stderr == "Rigor.A.one: depends on sorryAx\n"


def test_the_program_hands_the_address_of_lean_to_the_shell() -> None:
    """The proof job downloads from the one line that this program prints."""
    completed = _program("lean_release", "url")
    assert (completed.returncode, completed.stdout) == (0, LEAN_URL + "\n")
