# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the cyclomatic complexity budget
"""Run the complexity budget gate with real Ruff over real modules."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest
from repository_audit_git_repository import GitRepository

from tools._repository import ROOT
from tools.check_complexity_budget import BUDGET, main

LIMIT = "[tool.ruff.lint.mccabe]\nmax-complexity = 2\n"
# Complexities: ``branch`` 3, ``Shape.branch`` 4, ``Shape.Edge.branch`` 3 and ``outer.inner`` 3
# inside ``outer`` 4.
MODULE = '''"""A module with functions above and at the limit of two."""


def flat(value: int) -> int:
    """Return one of two values."""
    if value:
        return 1
    return 0


@staticmethod
def branch(value: int) -> int:
    """Return one of three values."""
    if value > 1:
        return 2
    if value:
        return 1
    return 0


class Shape:
    """Hold a method of the same name and a class with another."""

    class Edge:
        """Hold the third."""

        def branch(self, value: int) -> int:
            """Return one of three values."""
            if value > 1:
                return 2
            if value:
                return 1
            return 0

    async def branch(self, value: int) -> int:
        """Return one of four values."""
        if value > 2:
            return 3
        if value > 1:
            return 2
        if value:
            return 1
        return 0


def outer() -> None:
    """Hold a nested function."""

    def inner(value: int) -> int:
        if value > 1:
            return 2
        if value:
            return 1
        return 0

    inner(1)
'''
NAMES = {
    "branch": 3,
    '"Shape.Edge.branch"': 3,
    '"Shape.branch"': 4,
    "outer": 4,
    '"outer.inner"': 3,
}


def _ceilings(path: str = "src/module.py", **changes: int | None) -> str:
    """Return a budget file for the module.

    Parameters
    ----------
    path : str
        The path of the module.
    **changes : int | None
        Another ceiling for a function, or None to leave the function out.

    Returns
    -------
    str
        The text of the budget file.
    """
    values = {**NAMES, **changes}
    lines = [f"{name} = {value}\n" for name, value in values.items() if value is not None]
    return f'[ceilings."{path}"]\n' + "".join(lines)


def _project(root: Path, ceilings: str, pyproject: str = LIMIT, module: str = MODULE) -> Path:
    """Commit a project with one module, its Ruff limit and its budget.

    Parameters
    ----------
    root : Path
        The folder that receives the project.
    ceilings : str
        The budget file's text.
    pyproject : str
        The project configuration.
    module : str
        The module's source.

    Returns
    -------
    Path
        The project directory.
    """
    repository = GitRepository.create(root / "project")
    repository.write_text("src/module.py", module)
    repository.write_text("pyproject.toml", pyproject)
    repository.write_text(BUDGET, ceilings)
    repository.commit()
    return repository.root


def test_the_committed_budget_holds_the_repository(capsys: pytest.CaptureFixture[str]) -> None:
    """The repository's own functions equal their recorded ceilings.

    Parameters
    ----------
    capsys : pytest.CaptureFixture[str]
        The gate's output.
    """
    assert main() == 0
    assert capsys.readouterr().out.startswith("complexity budget: limit 10, ")


@pytest.mark.parametrize(
    ("ceilings", "messages"),
    [
        (_ceilings(), []),
        (
            _ceilings(branch=None),
            ["src/module.py branch: complexity 3, above the limit of 2"],
        ),
        (
            _ceilings(outer=3),
            ["src/module.py outer: complexity 4, above its ceiling of 3"],
        ),
        (
            _ceilings(outer=5),
            ["src/module.py outer: complexity 4, below its ceiling of 5; lower it"],
        ),
        (
            _ceilings(flat=3, gone=3),
            [
                "src/module.py flat: not above 2 any more; remove its ceiling",
                "src/module.py gone: not above 2 any more; remove its ceiling",
            ],
        ),
    ],
    ids=["equal", "missing", "above", "below", "stale"],
)
def test_functions_must_equal_their_ceilings(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], ceilings: str, messages: list[str]
) -> None:
    """Equal values pass; a missing, exceeded, loose or stale ceiling names its function.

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
    root = _project(tmp_path, ceilings)
    assert main(root=root) == (1 if messages else 0)
    output = capsys.readouterr()
    assert output.err.splitlines() == [f"complexity budget: {message}" for message in messages]
    if not messages:
        assert output.out == "complexity budget: limit 2, 5 functions at their ceilings\n"


@pytest.mark.parametrize("tree", ["src", "tools", "tests", "fuzz", "benchmarks"])
def test_every_maintained_folder_is_measured(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], tree: str
) -> None:
    """A complex function in any maintained folder needs a ceiling.

    Parameters
    ----------
    tmp_path : Path
        Owned project directory.
    capsys : pytest.CaptureFixture[str]
        The gate's output.
    tree : str
        The folder that holds a second module.
    """
    root = _project(tmp_path, _ceilings())
    (root / tree / "deep").mkdir(parents=True)
    (root / tree / "deep" / "more.py").write_bytes(MODULE.encode())
    assert main(root=root) == 1
    assert [line.split(":")[1] for line in capsys.readouterr().err.splitlines()] == [
        f" {tree}/deep/more.py {name}"
        for name in ("Shape.Edge.branch", "Shape.branch", "branch", "outer", "outer.inner")
    ]


@pytest.mark.parametrize(
    ("changes", "module"),
    [
        ({}, "# ruff: noqa\n" + MODULE),
        (
            {},
            MODULE.replace(
                "def branch(value: int) -> int:", "def branch(value: int) -> int:  # noqa: C901"
            ),
        ),
        (
            {"pyproject.toml": LIMIT + '[tool.ruff.lint.per-file-ignores]\n"src/*" = ["C901"]\n'},
            MODULE,
        ),
        ({"pyproject.toml": LIMIT + '[tool.ruff.lint]\nignore = ["C901"]\n'}, MODULE),
        ({"src/ruff.toml": "[lint.mccabe]\nmax-complexity = 50\n"}, MODULE),
    ],
    ids=["file-comment", "line-comment", "per-file", "ignored-rule", "subfolder"],
)
def test_no_suppression_lifts_the_limit(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], changes: dict[str, str], module: str
) -> None:
    """A comment, an exception or a subfolder's configuration hides no function.

    Parameters
    ----------
    tmp_path : Path
        Owned project directory.
    capsys : pytest.CaptureFixture[str]
        The gate's output.
    changes : dict[str, str]
        Files that try to switch the rule off.
    module : str
        The module's source.
    """
    root = _project(tmp_path, _ceilings(branch=None), module=module)
    for path, text in changes.items():
        (root / path).write_bytes(text.encode())
    assert main(root=root) == 1
    assert capsys.readouterr().err == (
        "complexity budget: src/module.py branch: complexity 3, above the limit of 2\n"
    )


@pytest.mark.parametrize(
    ("pyproject", "ceilings", "module", "message"),
    [
        ("[tool.ruff]\nline-length = 99\n", _ceilings(), MODULE, "must set max-complexity"),
        ("tool = 1\n", _ceilings(), MODULE, "must set max-complexity"),
        (LIMIT.replace("2", "0"), _ceilings(), MODULE, "must set max-complexity"),
        (LIMIT.replace("2", "true"), _ceilings(), MODULE, "must set max-complexity"),
        (LIMIT, "ceilings = 1\n", MODULE, "must map each file"),
        (LIMIT, "[ceilings]\nbranch = 3\n", MODULE, "must map each file"),
        (LIMIT, _ceilings(branch=2), MODULE, "src/module.py branch needs an integer above 2"),
        (LIMIT, _ceilings().replace("4", "4.0"), MODULE, "needs an integer above 2"),
        (LIMIT, "[ceilings\n", MODULE, "line 1"),
        (LIMIT + "[tool.ruff.lint]\nunknown = 1\n", _ceilings(), MODULE, "Ruff failed: "),
        (LIMIT, _ceilings(), MODULE + "def broken(:\n", "budget: src/module.py: "),
    ],
    ids=[
        "no-limit",
        "no-table",
        "zero-limit",
        "true-limit",
        "no-files",
        "no-functions",
        "ceiling-at-limit",
        "fraction",
        "no-toml",
        "ruff-refuses",
        "syntax",
    ],
)
def test_an_unusable_input_is_refused(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    pyproject: str,
    ceilings: str,
    module: str,
    message: str,
) -> None:
    """A configuration, budget or module that cannot be judged stops the gate.

    Parameters
    ----------
    tmp_path : Path
        Owned project directory.
    capsys : pytest.CaptureFixture[str]
        The gate's output.
    pyproject : str
        The project configuration.
    ceilings : str
        The budget file's text.
    module : str
        The module's source.
    message : str
        Text the refusal must contain.
    """
    assert main(root=_project(tmp_path, ceilings, pyproject, module)) == 2
    output = capsys.readouterr()
    assert output.err.startswith("complexity budget: ")
    assert message in output.err
    assert output.out == ""


@pytest.mark.parametrize(
    ("pyproject", "ceilings", "messages"),
    [
        (LIMIT, _ceilings(), []),
        (LIMIT, _ceilings(flat=9), ["src/module.py flat: the ceiling of 9 is above 2 in HEAD"]),
        (LIMIT, _ceilings(outer=5), ["src/module.py outer: the ceiling of 5 is above 4 in HEAD"]),
        (
            LIMIT,
            _ceilings(branch=4).replace('"Shape.branch" = 4', '"Shape.branch" = 5'),
            [
                "src/module.py Shape.branch: the ceiling of 5 is above 4 in HEAD",
                "src/module.py branch: the ceiling of 4 is above 3 in HEAD",
            ],
        ),
        (
            LIMIT.replace("2", "3"),
            '[ceilings."src/module.py"]\n"Shape.branch" = 4\nouter = 4\n',
            ["the limit of 3 is above the limit of 2 in HEAD"],
        ),
        (LIMIT.replace("2", "1"), _ceilings(flat=2), []),
    ],
    ids=["same", "added", "raised", "two-raised", "higher-limit", "lower-limit"],
)
def test_the_record_allows_no_more_than_the_base(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    pyproject: str,
    ceilings: str,
    messages: list[str],
) -> None:
    """A change may lower the limit and the ceilings, but neither raise nor add one.

    Parameters
    ----------
    tmp_path : Path
        Owned project directory.
    capsys : pytest.CaptureFixture[str]
        The gate's output.
    pyproject : str
        The changed project configuration.
    ceilings : str
        The changed budget file.
    messages : list[str]
        What the gate must say about the record, nothing when it passes.
    """
    root = _project(tmp_path, _ceilings())
    (root / "pyproject.toml").write_bytes(pyproject.encode())
    (root / BUDGET).write_bytes(ceilings.encode())
    assert main(root=root) == (1 if messages else 0)
    errors = capsys.readouterr().err.splitlines()
    assert [line for line in errors if line.endswith("in HEAD")] == [
        f"complexity budget: {message}" for message in messages
    ]


def test_a_worse_function_cannot_bring_its_own_ceiling(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A change that raises a function and its ceiling together fails against its base.

    Parameters
    ----------
    tmp_path : Path
        Owned project directory.
    capsys : pytest.CaptureFixture[str]
        The gate's output.
    """
    root = _project(tmp_path, _ceilings())
    repository = GitRepository(root=root, git="git")
    base = repository.git_command("rev-parse", "HEAD").stdout.strip()
    worse = MODULE.replace(
        "    if value > 1:\n        return 2\n",
        "    if value > 5:\n        return 5\n    if value > 1:\n        return 2\n",
        1,
    )
    repository.write_text("src/module.py", worse)
    repository.write_text(BUDGET, _ceilings(branch=4))
    repository.commit()
    assert main(["--base", base], root) == 1
    assert capsys.readouterr().err == (
        f"complexity budget: src/module.py branch: the ceiling of 4 is above 3 in {base}\n"
    )


def test_a_committed_higher_limit_is_compared_with_the_base(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The limit to compare with is the one of the base, not the one of the last commit.

    Parameters
    ----------
    tmp_path : Path
        Owned project directory.
    capsys : pytest.CaptureFixture[str]
        The gate's output.
    """
    root = _project(tmp_path, _ceilings())
    repository = GitRepository(root=root, git="git")
    base = repository.git_command("rev-parse", "HEAD").stdout.strip()
    repository.write_text("pyproject.toml", LIMIT.replace("2", "3"))
    repository.write_text(BUDGET, '[ceilings."src/module.py"]\n"Shape.branch" = 4\nouter = 4\n')
    repository.commit()
    assert main(["--base", base], root) == 1
    assert capsys.readouterr().err == (
        f"complexity budget: the limit of 3 is above the limit of 2 in {base}\n"
    )


def test_a_project_can_be_named_by_a_link(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Ruff reports real paths, which still belong to the project.

    Parameters
    ----------
    tmp_path : Path
        Owned project directory.
    capsys : pytest.CaptureFixture[str]
        The gate's output.
    """
    link = tmp_path / "link"
    link.symlink_to(_project(tmp_path, _ceilings()), target_is_directory=True)
    assert main(root=link) == 0
    assert capsys.readouterr().err == ""


def test_the_first_record_needs_no_base_record(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A base commit without a budget file accepts the starting record.

    Parameters
    ----------
    tmp_path : Path
        Owned project directory.
    capsys : pytest.CaptureFixture[str]
        The gate's output.
    """
    root = _project(tmp_path, _ceilings())
    GitRepository(root=root, git="git").git_command("rm", "--cached", "--quiet", BUDGET)
    GitRepository(root=root, git="git").git_command("commit", "-m", "test: no record")
    assert main(root=root) == 0
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize(
    ("base", "message"),
    [
        ("missing", "cannot read the base missing: "),
        ("--all", "cannot read the base --all: "),
        ("HEAD", "must set max-complexity"),
    ],
    ids=["unknown", "option", "no-limit-in-base"],
)
def test_an_unusable_base_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], base: str, message: str
) -> None:
    """A commit that Git does not know, or a base without a limit, stops the gate.

    Parameters
    ----------
    tmp_path : Path
        Owned project directory.
    capsys : pytest.CaptureFixture[str]
        The gate's output.
    base : str
        The commit to compare with.
    message : str
        Text the refusal must contain.
    """
    root = _project(tmp_path, _ceilings())
    repository = GitRepository(root=root, git="git")
    repository.git_command("rm", "--cached", "--quiet", "pyproject.toml")
    repository.git_command("commit", "-m", "test: no configuration")
    assert main([f"--base={base}"], root) == 2
    assert message in capsys.readouterr().err


def test_each_definition_of_a_name_has_its_own_ceiling(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The second ``branch`` and the methods of the second ``Shape`` are named apart.

    An overload is not a further definition, so adding one keeps the name of the function.

    Parameters
    ----------
    tmp_path : Path
        Owned project directory.
    capsys : pytest.CaptureFixture[str]
        The gate's output.
    """
    overloads = "".join(
        f"@{name}\ndef branch(value: {kind}) -> int: ...\n\n\n"
        for name, kind in [("overload", "int"), ("typing.overload", "bool")]
    )
    root = _project(tmp_path, _ceilings(), module=overloads + MODULE + overloads + MODULE)
    assert main(root=root) == 1
    assert capsys.readouterr().err.splitlines() == [
        f"complexity budget: src/module.py {name}: complexity {value}, above the limit of 2"
        for name, value in [
            ("Shape#2.Edge.branch", 3),
            ("Shape#2.branch", 4),
            ("branch#2", 3),
            ("outer#2", 4),
            ("outer#2.inner", 3),
        ]
    ]


def test_a_missing_budget_is_refused(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """A project without a budget file is refused.

    Parameters
    ----------
    tmp_path : Path
        Owned project directory.
    capsys : pytest.CaptureFixture[str]
        The gate's output.
    """
    root = _project(tmp_path, _ceilings())
    (root / BUDGET).unlink()
    assert main(root=root) == 2
    assert "complexity_budget.toml" in capsys.readouterr().err


def test_a_project_below_the_limit_needs_no_ceiling(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Without a function above the limit, an empty record is right.

    Parameters
    ----------
    tmp_path : Path
        Holds the project.
    capsys : pytest.CaptureFixture[str]
        The report.
    """
    module = '"""A module."""\n\nVALUE = 1\n'
    root = _project(tmp_path, "[ceilings]\n", module=module)
    assert main(root=root) == 0
    assert capsys.readouterr().out == "complexity budget: limit 2, 0 functions at their ceilings\n"


@pytest.mark.parametrize(
    ("base", "status", "report"),
    [
        ("HEAD", 0, "complexity budget: limit 10, "),
        ("no-such-commit", 2, "complexity budget: cannot read the base no-such-commit: "),
    ],
)
def test_the_module_runs_as_a_program(base: str, status: int, report: str) -> None:
    """The command of the workflow and of the commit hook reads its base and reports its status.

    Parameters
    ----------
    base : str
        The commit whose record is trusted.
    status : int
        The expected exit status.
    report : str
        The expected start of the report.
    """
    completed = subprocess.run(
        [sys.executable, "-m", "tools.check_complexity_budget", "--base", base],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert completed.returncode == status, completed.stderr
    assert (completed.stdout + completed.stderr).startswith(report)
