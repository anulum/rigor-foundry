# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — spelling check tests
"""Run the real pinned Typos over real directories."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS

from tools._repository import ROOT
from tools.check_typos import main

# Joined here, so that the check of this repository does not find the word itself.
MISSPELT = "".join(("rec", "ieve"))


def test_a_misspelt_word_fails_and_is_named(
    tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    """The status of Typos and its finding reach the caller."""
    page = tmp_path / "page.md"
    page.write_text("They receive a letter.\n", encoding="utf-8")
    assert main(tmp_path) == 0
    assert capfd.readouterr().out == ""
    page.write_text(f"They {MISSPELT} a letter.\n", encoding="utf-8")
    assert main(tmp_path) == 2
    assert f"`{MISSPELT}` should be `receive`" in capfd.readouterr().out


def test_the_configuration_of_the_directory_applies(tmp_path: Path) -> None:
    """A word that ``_typos.toml`` accepts is no finding."""
    (tmp_path / "page.md").write_text(f"They {MISSPELT} a letter.\n", encoding="utf-8")
    (tmp_path / "_typos.toml").write_text(
        f'[default.extend-words]\n{MISSPELT} = "{MISSPELT}"\n', encoding="utf-8"
    )
    assert main(tmp_path) == 0


@pytest.mark.parametrize(
    ("line", "status"),
    [
        ("The behaviour of rigor.", 0),
        ("The behavior of it.", 2),
        ("Its `behavior`, and ``a `b` behavior`` too.", 0),
        ("Its `code` and the behavior of `it`.", 2),
        ("See [the page](behavior.md#behavior) and https://example.org/behavior.", 0),
        ("See [the behavior](page.md).", 2),
        ("```text\nbehavior\n```", 0),
        ("```text\ncode\n```\nbehavior\n```text\ncode\n```", 2),
        ("### Review the behavior (PW.2)", 0),
        ("### Review the behavior", 2),
        ("The behavior (PW.2)", 2),
    ],
)
def test_the_prose_of_a_page_is_british_english(
    tmp_path: Path, capfd: pytest.CaptureFixture[str], line: str, status: int
) -> None:
    """The policy of this repository judges words, not code, addresses or link targets.

    Parameters
    ----------
    tmp_path : Path
        Holds the page and the policy.
    capfd : pytest.CaptureFixture[str]
        Captures the finding.
    line : str
        The text of the page.
    status : int
        The status of Typos.
    """
    shutil.copyfile(ROOT / "_typos.toml", tmp_path / "_typos.toml")
    (tmp_path / "page.md").write_text(f"{line}\n", encoding="utf-8")
    assert main(tmp_path) == status
    assert ("`behavior` should be `behaviour`" in capfd.readouterr().out) is (status == 2)


@pytest.mark.parametrize("present", [False, True])
def test_only_the_pinned_executable_is_run(
    tmp_path: Path, capfd: pytest.CaptureFixture[str], present: bool
) -> None:
    """A missing or different executable fails with the command that installs the right one."""
    program = tmp_path / "typos"
    if present:
        program.write_text("#!/bin/sh\ntouch started\n", encoding="utf-8")
        program.chmod(0o700)
    assert main(tmp_path, program) == 1
    refusal = capfd.readouterr().err
    assert str(program) in refusal
    assert "python -m tools.install_typos" in refusal
    assert not (tmp_path / "started").exists()


def test_this_repository_has_no_misspelt_word() -> None:
    """The module runs as a program and passes over the repository that holds it."""
    completed = subprocess.run(  # nosec B603
        [sys.executable, "-m", "tools.check_typos"],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )
    assert (completed.returncode, completed.stdout, completed.stderr) == (0, "", "")
