# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the pydoclint docstring consistency budget
"""Run the docstring budget gate with real pydoclint over real packages."""

from __future__ import annotations

import runpy
from pathlib import Path

import pytest

from tools.check_docstring_budget import BUDGET, PACKAGE, ROOT, main

# One defaulted argument documented without its default, and one documented argument
# that is not the function's: DOC105 and DOC103 with the default check, DOC103 without.
MODULE = '''"""A module whose docstrings disagree with two signatures."""


def add(a: int, b: int = 2) -> int:
    """Add two numbers.

    Parameters
    ----------
    a : int
        The first.
    b : int
        The second.

    Returns
    -------
    int
        The sum.
    """
    return a + b


def scale(value: float) -> float:
    """Scale a value.

    Parameters
    ----------
    factor : float
        The factor.

    Returns
    -------
    float
        The scaled value.
    """
    return value * 2
'''
OPTIONS = 'style = "numpy"\nskip-checking-short-docstrings = true\ncheck-arg-defaults = true\n'


def _project(root: Path, options: str, ceilings: str) -> Path:
    """Write a project with the package module, its pydoclint options and its budget.

    Parameters
    ----------
    root : Path
        The project directory.
    options : str
        The body of ``[tool.pydoclint]``.
    ceilings : str
        The budget file's text.

    Returns
    -------
    Path
        The project directory.
    """
    (root / PACKAGE).mkdir(parents=True)
    (root / PACKAGE / "module.py").write_text(MODULE, encoding="utf-8")
    (root / "pyproject.toml").write_text(f"[tool.pydoclint]\n{options}", encoding="utf-8")
    (root / "tools").mkdir()
    (root / BUDGET).write_text(ceilings, encoding="utf-8")
    return root


def test_the_committed_budget_holds_the_package(capsys: pytest.CaptureFixture[str]) -> None:
    """The repository's own findings equal its recorded ceilings."""
    assert main(ROOT) == 0
    assert capsys.readouterr().out.startswith("docstring budget: ")


@pytest.mark.parametrize(
    ("ceilings", "messages"),
    [
        ("[ceilings]\nDOC103 = 1\nDOC105 = 1\n", []),
        ("[ceilings]\nDOC103 = 1\n", ["DOC105: 1 findings and no recorded ceiling"]),
        (
            "[ceilings]\nDOC103 = 2\nDOC105 = 1\n",
            ["DOC103: 1 findings, below the ceiling of 2; lower it"],
        ),
        (
            "[ceilings]\nDOC101 = 1\nDOC103 = 1\nDOC105 = 1\n",
            ["DOC101: no findings left; remove its ceiling"],
        ),
    ],
)
def test_counts_must_equal_the_ceilings(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], ceilings: str, messages: list[str]
) -> None:
    """Equal counts pass; a missing, a higher or a stale ceiling fails with its rule named.

    Parameters
    ----------
    tmp_path : Path
        Owned project directory.
    capsys : pytest.CaptureFixture[str]
        The gate's output.
    ceilings : str
        The budget file's text.
    messages : list[str]
        The departures the gate must report, none when it passes.
    """
    root = _project(tmp_path, OPTIONS, ceilings)
    assert main(root) == (1 if messages else 0)
    output = capsys.readouterr()
    assert output.err.splitlines() == [f"docstring budget: {message}" for message in messages]
    if not messages:
        assert output.out == "docstring budget: 2 findings at 2 ceilings\n"


def test_a_count_above_its_ceiling_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A second module that adds a finding raises the count past its ceiling.

    Parameters
    ----------
    tmp_path : Path
        Owned project directory.
    capsys : pytest.CaptureFixture[str]
        The gate's output.
    """
    root = _project(tmp_path, OPTIONS, "[ceilings]\nDOC103 = 1\nDOC105 = 1\n")
    (root / PACKAGE / "nested").mkdir()
    (root / PACKAGE / "nested" / "copy.py").write_text(MODULE, encoding="utf-8")
    assert main(root) == 1
    assert capsys.readouterr().err.splitlines() == [
        "docstring budget: DOC103: 2 findings, above the ceiling of 1",
        "docstring budget: DOC105: 2 findings, above the ceiling of 1",
    ]


def test_the_configured_options_reach_pydoclint(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Without the default check, the undocumented default is no finding.

    Parameters
    ----------
    tmp_path : Path
        Owned project directory.
    capsys : pytest.CaptureFixture[str]
        The gate's output.
    """
    options = 'style = "numpy"\ncheck-arg-defaults = false\n'
    root = _project(tmp_path, options, "[ceilings]\nDOC103 = 1\n")
    assert main(root) == 0
    assert capsys.readouterr().out == "docstring budget: 1 findings at 1 ceilings\n"


@pytest.mark.parametrize(
    ("options", "ceilings", "message"),
    [
        ('style = "google"\n', "[ceilings]\nDOC103 = 1\n", 'must set style = "numpy"'),
        (OPTIONS + "check-class-attributes = false\n", "[ceilings]\n", "check-class-attributes"),
        (OPTIONS, "ceilings = 1\n", "positive integers"),
        (OPTIONS, "[ceilings]\nDOC103 = 0\n", "positive integers"),
        (OPTIONS, "[ceilings]\nDOC103 = true\n", "positive integers"),
        (OPTIONS, "[ceilings]\nD103 = 1\n", "positive integers"),
    ],
)
def test_an_unusable_configuration_or_budget_is_refused(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    options: str,
    ceilings: str,
    message: str,
) -> None:
    """Another style, an option the gate does not apply or a malformed budget stops it.

    Parameters
    ----------
    tmp_path : Path
        Owned project directory.
    capsys : pytest.CaptureFixture[str]
        The gate's output.
    options : str
        The body of ``[tool.pydoclint]``.
    ceilings : str
        The budget file's text.
    message : str
        Text the refusal must contain.
    """
    root = _project(tmp_path, options, ceilings)
    assert main(root) == 2
    assert message in capsys.readouterr().err


def test_a_missing_table_or_budget_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A project without ``[tool.pydoclint]``, or without a budget file, is refused.

    Parameters
    ----------
    tmp_path : Path
        Owned project directory.
    capsys : pytest.CaptureFixture[str]
        The gate's output.
    """
    root = _project(tmp_path, OPTIONS, "[ceilings]\nDOC103 = 1\nDOC105 = 1\n")
    (root / "pyproject.toml").write_text("[tool.ruff]\nline-length = 99\n", encoding="utf-8")
    assert main(root) == 2
    assert 'must set style = "numpy"' in capsys.readouterr().err
    (root / "pyproject.toml").write_text(f"[tool.pydoclint]\n{OPTIONS}", encoding="utf-8")
    (root / BUDGET).unlink()
    assert main(root) == 2
    assert "docstring_budget.toml" in capsys.readouterr().err


def test_the_module_entry_point_runs_the_gate() -> None:
    """Running the module as a program exits with the gate's status."""
    with pytest.raises(SystemExit) as exited:
        runpy.run_module("tools.check_docstring_budget", run_name="__main__")
    assert exited.value.code == 0
