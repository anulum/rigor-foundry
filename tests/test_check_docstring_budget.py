# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the pydoclint docstring consistency budget
"""Run the docstring budget gate with real pydoclint over real modules."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest
from repository_audit_git_repository import GitRepository

from tools._repository import ROOT
from tools.check_docstring_budget import BUDGET, main

OPTIONS = """[tool.pydoclint]
style = "numpy"
skip-checking-short-docstrings = true
check-arg-defaults = true
"""
ADD = '''def add(a: int, b: int = 2) -> int:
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
'''
GOOD_ADD = ADD.replace("b : int\n", "b : int, default=2\n")
SHAPE = '''class Shape:
    """Hold a size.

    Attributes
    ----------
    size : int
        The size.
    """

    size: int = 1
    edges: int = 4
    """The number of edges."""
    corners: int = 4
    """The number of corners."""

    def scale(self, value: float) -> float:
        """Scale a value.

        Parameters
        ----------
        factor : float
            The factor.
        """
        return value * self.size
'''
# ``add`` leaves out a default. ``Shape`` documents two attributes beside them, which pydoclint
# reports at each attribute's own line, and ``Shape.scale`` another argument and no result.
MODULE = f'"""A module whose docstrings disagree with their definitions."""\n\n\n{ADD}\n\n{SHAPE}'
FINDINGS = {
    "Shape": ["DOC601", "DOC603", "DOC606", "DOC606"],
    '"Shape.scale"': ["DOC103", "DOC201", "DOC203"],
    "add": ["DOC105"],
}


def _record(path: str = "src/rigor_foundry/module.py", **changes: list[str] | None) -> str:
    """Return a budget file for the module.

    Parameters
    ----------
    path : str
        The path of the module.
    **changes : list[str] | None
        Other rules for a definition, or None to leave the definition out.

    Returns
    -------
    str
        The text of the budget file.
    """
    values = {**FINDINGS, **changes}
    lines = [f"{name} = {rules}\n" for name, rules in values.items() if rules is not None]
    return f'[findings."{path}"]\n' + "".join(lines)


def _project(root: Path, record: str, options: str = OPTIONS, module: str = MODULE) -> Path:
    """Commit a project with one module, its pydoclint options and its budget.

    Parameters
    ----------
    root : Path
        The folder that receives the project.
    record : str
        The budget file's text.
    options : str
        The project configuration.
    module : str
        The module's source.

    Returns
    -------
    Path
        The project directory.
    """
    repository = GitRepository.create(root / "project")
    repository.write_text("src/rigor_foundry/module.py", module)
    repository.write_text("pyproject.toml", options)
    repository.write_text(BUDGET, record)
    repository.commit()
    return repository.root


def test_the_committed_budget_holds_the_package(capsys: pytest.CaptureFixture[str]) -> None:
    """The findings in the repository's own package are the recorded ones.

    Parameters
    ----------
    capsys : pytest.CaptureFixture[str]
        The gate's output.
    """
    assert main() == 0
    assert capsys.readouterr().out.startswith("docstring budget: ")


@pytest.mark.parametrize(
    ("record", "messages"),
    [
        (_record(), []),
        (_record(add=None), ["module.py add: not recorded, repair the docstring: DOC105"]),
        (
            _record(add=None, Shape=None),
            [
                "module.py Shape: not recorded, repair the docstring: "
                "DOC601, DOC603, DOC606, DOC606",
                "module.py add: not recorded, repair the docstring: DOC105",
            ],
        ),
        (
            _record(Shape=["DOC603"]),
            ["module.py Shape: not recorded, repair the docstring: DOC601, DOC606, DOC606"],
        ),
        (
            _record(add=["DOC105", "DOC105", "DOC101"]),
            ["module.py add: repaired, remove from the record: DOC101, DOC105"],
        ),
        (
            _record(gone=["DOC101"]),
            ["module.py gone: repaired, remove from the record: DOC101"],
        ),
        (
            _record() + '[findings."src/rigor_foundry/gone.py"]\nadd = ["DOC105"]\n',
            ["gone.py add: repaired, remove from the record: DOC105"],
        ),
    ],
    ids=[
        "equal",
        "definition",
        "two-definitions",
        "rule",
        "repaired-rule",
        "gone-definition",
        "gone-file",
    ],
)
def test_findings_must_equal_the_record(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], record: str, messages: list[str]
) -> None:
    """A finding without an entry fails, and so does an entry without a finding.

    Parameters
    ----------
    tmp_path : Path
        Owned project directory.
    capsys : pytest.CaptureFixture[str]
        The gate's output.
    record : str
        The budget file's text.
    messages : list[str]
        The departures the gate must report, none when it passes.
    """
    root = _project(tmp_path, record)
    assert main(root=root) == (1 if messages else 0)
    output = capsys.readouterr()
    assert output.err.splitlines() == [
        f"docstring budget: src/rigor_foundry/{message}" for message in messages
    ]
    if not messages:
        assert output.out == "docstring budget: 8 findings in 3 definitions, all recorded\n"


def test_every_module_and_definition_counts(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A subfolder is read, and so is a second function of a name and one on a single line.

    Parameters
    ----------
    tmp_path : Path
        Owned project directory.
    capsys : pytest.CaptureFixture[str]
        The gate's output.
    """
    root = _project(tmp_path, _record())
    nested = root / "src/rigor_foundry/nested/module.py"
    nested.parent.mkdir()
    line = 'def line(a: int) -> int: "Add.\\n\\nReturns\\n-------\\nint\\n    It.\\n"; return a\n'
    nested.write_bytes(f'"""Another module."""\n\n\n{GOOD_ADD}\n\n{ADD}\n\n{line}'.encode())
    assert main(root=root) == 1
    assert capsys.readouterr().err == (
        "docstring budget: src/rigor_foundry/nested/module.py add#2: "
        "not recorded, repair the docstring: DOC105\n"
        "docstring budget: src/rigor_foundry/nested/module.py line: "
        "not recorded, repair the docstring: DOC101, DOC103\n"
    )


@pytest.mark.parametrize(
    ("record", "messages"),
    [
        (_record(), []),
        (_record(add=None), []),
        (_record(add=["DOC101", "DOC105"]), ["add: added to the record of HEAD: DOC101"]),
        (_record(add=["DOC105", "DOC105"]), ["add: added to the record of HEAD: DOC105"]),
        (_record(new=["DOC203"]), ["new: added to the record of HEAD: DOC203"]),
    ],
    ids=["same", "removed", "rule", "same-rule", "definition"],
)
def test_the_record_holds_no_more_than_the_base(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], record: str, messages: list[str]
) -> None:
    """A change may remove an entry, but it cannot add one.

    Parameters
    ----------
    tmp_path : Path
        Owned project directory.
    capsys : pytest.CaptureFixture[str]
        The gate's output.
    record : str
        The changed budget file.
    messages : list[str]
        What the gate must say about the record, nothing when it passes.
    """
    root = _project(tmp_path, _record())
    (root / BUDGET).write_bytes(record.encode())
    assert main(root=root) == (0 if record == _record() else 1)
    errors = capsys.readouterr().err.splitlines()
    assert [line for line in errors if "HEAD" in line] == [
        f"docstring budget: src/rigor_foundry/module.py {message}" for message in messages
    ]


def test_a_repaired_docstring_does_not_pay_for_a_new_finding(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The count of each rule stays, yet the function that breaks it now is named.

    Parameters
    ----------
    tmp_path : Path
        Owned project directory.
    capsys : pytest.CaptureFixture[str]
        The gate's output.
    """
    root = _project(tmp_path, _record())
    repository = GitRepository(root=root, git="git")
    base = repository.git_command("rev-parse", "HEAD").stdout.strip()
    new = ADD.replace("def add(", "def total(")
    changed = MODULE.replace(ADD, f"{GOOD_ADD}\n\n{new}")
    repository.write_text("src/rigor_foundry/module.py", changed)
    repository.write_text(BUDGET, _record(add=None, total=["DOC105"]))
    repository.commit()
    assert main(["--base", base], root) == 1
    assert capsys.readouterr().err == (
        "docstring budget: src/rigor_foundry/module.py total: "
        f"added to the record of {base}: DOC105\n"
    )


@pytest.mark.parametrize("earlier", ["[ceilings]\nDOC105 = 1\n", None], ids=["counts", "none"])
def test_the_first_record_needs_no_base_record(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], earlier: str | None
) -> None:
    """A base commit that counts per rule, or has no budget file, accepts the first record.

    Parameters
    ----------
    tmp_path : Path
        Owned project directory.
    capsys : pytest.CaptureFixture[str]
        The gate's output.
    earlier : str | None
        The budget file of the base commit, or None for no such file.
    """
    root = _project(tmp_path, earlier or _record())
    if earlier is None:
        repository = GitRepository(root=root, git="git")
        repository.git_command("rm", "--cached", "--quiet", BUDGET)
        repository.git_command("commit", "-m", "test: no record")
    (root / BUDGET).write_bytes(_record().encode())
    assert main(root=root) == 0
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize(
    ("options", "record", "module", "message"),
    [
        ("[tool.ruff]\nline-length = 99\n", _record(), MODULE, "[tool.pydoclint] must set"),
        (OPTIONS.replace("numpy", "google"), _record(), MODULE, "[tool.pydoclint] must set"),
        (
            OPTIONS + "check-class-attributes = false\n",
            _record(),
            MODULE,
            "[tool.pydoclint] must set",
        ),
        (OPTIONS.replace("[", "", 1), _record(), MODULE, "line 1"),
        (OPTIONS, "[ceilings]\nDOC105 = 1\n", MODULE, "must map each file"),
        (OPTIONS, '[findings]\nadd = ["DOC105"]\n', MODULE, "must map each file"),
        (OPTIONS, _record(add=[]), MODULE, "module.py add needs a list of pydoclint rule"),
        (OPTIONS, _record(add=["D105"]), MODULE, "module.py add needs a list"),
        (OPTIONS, _record().replace("['DOC105']", "[105]"), MODULE, "module.py add needs a list"),
        (OPTIONS, _record().replace("['DOC105']", "1"), MODULE, "module.py add needs a list"),
        (OPTIONS, _record(), MODULE + "def broken(:\n", "invalid syntax"),
    ],
    ids=[
        "no-options",
        "other-style",
        "further-option",
        "no-toml",
        "counts",
        "no-definitions",
        "no-rules",
        "no-pydoclint-rule",
        "number-as-rule",
        "number",
        "syntax",
    ],
)
def test_an_unusable_input_is_refused(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    options: str,
    record: str,
    module: str,
    message: str,
) -> None:
    """Other options, a malformed record and a module that Python cannot read stop the gate.

    Parameters
    ----------
    tmp_path : Path
        Owned project directory.
    capsys : pytest.CaptureFixture[str]
        The gate's output.
    options : str
        The project configuration.
    record : str
        The budget file's text.
    module : str
        The module's source.
    message : str
        Text the refusal must contain.
    """
    assert main(root=_project(tmp_path, record, options, module)) == 2
    output = capsys.readouterr()
    assert output.err.startswith("docstring budget: ")
    assert message in output.err
    assert output.out == ""


@pytest.mark.parametrize(
    ("base", "message"),
    [
        ("missing", "cannot read the base missing: "),
        ("--all", "cannot read the base --all: "),
        ("HEAD", "must map each file"),
    ],
    ids=["unknown", "option", "malformed-record"],
)
def test_an_unusable_base_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], base: str, message: str
) -> None:
    """A commit that Git does not know, or a base with a malformed record, stops the gate.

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
    root = _project(tmp_path, "findings = 1\n")
    (root / BUDGET).write_bytes(_record().encode())
    assert main([f"--base={base}"], root) == 2
    assert message in capsys.readouterr().err


def test_a_missing_budget_is_refused(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """A project without a budget file is refused.

    Parameters
    ----------
    tmp_path : Path
        Owned project directory.
    capsys : pytest.CaptureFixture[str]
        The gate's output.
    """
    root = _project(tmp_path, _record())
    (root / BUDGET).unlink()
    assert main(root=root) == 2
    assert "docstring_budget.toml" in capsys.readouterr().err


def test_a_package_without_findings_needs_no_entry(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """When every docstring agrees with its definition, an empty record is right.

    Parameters
    ----------
    tmp_path : Path
        Holds the project.
    capsys : pytest.CaptureFixture[str]
        The report.
    """
    root = _project(tmp_path, "[findings]\n", module=f'"""A module."""\n\n\n{GOOD_ADD}')
    assert main(root=root) == 0
    assert capsys.readouterr().out == (
        "docstring budget: 0 findings in 0 definitions, all recorded\n"
    )


@pytest.mark.parametrize(
    ("base", "status", "report"),
    [
        ("HEAD", 0, "docstring budget: "),
        ("no-such-commit", 2, "docstring budget: cannot read the base no-such-commit: "),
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
        [sys.executable, "-m", "tools.check_docstring_budget", "--base", base],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert completed.returncode == status, completed.stderr
    assert (completed.stdout + completed.stderr).startswith(report)
