# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the recorded findings of the search for dead code
"""Run Vulture on small repositories and on this one, and compare it with a record."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from tools._repository import ROOT
from tools.check_dead_code import RECORD, main

MODULE = '''"""A module with one used and two unused names."""


def used() -> int:
    """Return a number."""
    return 1


def waiting() -> int:
    """Return a number that nobody asks for."""
    return used()


class Reader:
    """Read something."""

    def on_line(self) -> int:
        """Return a number that a library asks for."""
        return 1
'''
READER = MODULE[MODULE.index("class") :].replace("Reader", "Second")
WAITING = "src/unit.py: unused function 'waiting'"
CLASS = "src/unit.py: unused class 'Reader'"
CALLED = "src/unit.py: unused method 'on_line'"
REASON = '[[reason]]\ntext = "{}"\nfindings = [{}]\n'


def _reason(text: str, *findings: str) -> str:
    """Return one table of a record.

    Parameters
    ----------
    text : str
        The reason.
    *findings : str
        What stands under it.

    Returns
    -------
    str
        The table.
    """
    return REASON.format(text, ", ".join(f'"{finding}"' for finding in findings))


FITS = _reason("A library calls it.", CLASS, CALLED) + _reason("OPEN", WAITING)


def _repository(root: Path, record: str, module: str = MODULE) -> Path:
    """Write a repository with one module and a record.

    Parameters
    ----------
    root : Path
        The folder that receives the files.
    record : str
        The text of the record.
    module : str, default=MODULE
        The text of the module.

    Returns
    -------
    Path
        The repository.
    """
    for path, text in {RECORD: record, "src/unit.py": module}.items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text(text, encoding="utf-8")
    return root


def test_every_finding_is_printed_under_its_reason(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The report shows each finding, so the record is no way to hide one."""
    assert main(_repository(tmp_path, FITS)) == 0
    assert capsys.readouterr().out.splitlines() == [
        "A library calls it.",
        f"  {CLASS}",
        f"  {CALLED}",
        "OPEN",
        f"  {WAITING}",
        "dead code: 3 findings, each with a reason",
    ]


@pytest.mark.parametrize(
    ("record", "module", "message"),
    [
        (
            _reason("A library calls it.", CLASS, CALLED),
            MODULE,
            f"{WAITING}: found 1, recorded 0; finish what should use it, "
            "or record why it is there",
        ),
        (
            FITS,
            MODULE + "\n\nVALUE = waiting()\nprint(VALUE)\n",
            f"{WAITING}: found 0, recorded 1; correct the record",
        ),
        (
            FITS,
            MODULE + f"\n\n{READER}\n\nprint(Second)\n",
            f"{CALLED}: found 2, recorded 1; finish what should use it, or record why it is there",
        ),
    ],
)
def test_a_difference_from_the_record_fails(
    record: str, module: str, message: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A new finding, one that has gone and one that occurs once more are each named.

    Parameters
    ----------
    record : str
        The record.
    module : str
        The module that Vulture reads.
    message : str
        The difference.
    tmp_path : Path
        The folder of the repository.
    capsys : pytest.CaptureFixture[str]
        What the command prints.
    """
    assert main(_repository(tmp_path, record, module)) == 1
    printed = capsys.readouterr()
    assert (printed.out, printed.err) == ("", f"dead code: {message}\n")


def test_a_finding_that_a_file_has_twice_stands_there_twice(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Two classes of a file can each have a method of the same name."""
    record = _reason("A library calls it.", CLASS, CALLED, CALLED) + _reason("OPEN", WAITING)
    root = _repository(tmp_path, record, MODULE + f"\n\n{READER}\n\nprint(Second)\n")
    assert main(root) == 0
    out = capsys.readouterr().out
    assert f"  {CALLED} (2 times)\n" in out
    assert out.endswith("dead code: 4 findings, each with a reason\n")


def test_the_settings_of_the_project_hide_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """An ignored name in ``pyproject.toml`` is found as before."""
    root = _repository(tmp_path, _reason("A library calls it.", CLASS, CALLED))
    settings = '[tool.vulture]\nignore_names = ["waiting"]\nmin_confidence = 100\n'
    (root / "pyproject.toml").write_text(settings, encoding="utf-8")
    assert main(root) == 1
    assert WAITING in capsys.readouterr().err


@pytest.mark.parametrize(
    ("record", "message"),
    [
        ("", "must hold [[reason]] tables and nothing else"),
        (FITS + '[tool.vulture]\nignore_names = ["waiting"]\n', "tables and nothing else"),
        ('reason = "all of it"\n', "tables and nothing else"),
        ('reason = ["all of it"]\n', "a reason needs a text and its findings"),
        ("reason = [5]\n", "a reason needs a text and its findings"),
        ('reason = [["findings", "text"]]\n', "a reason needs a text and its findings"),
        ('[[reason]]\ntext = "why"\n', "a reason needs a text and its findings"),
        (f'{FITS}[[reason]]\ntext = "a"\nfindings = ["b"]\nline = 1\n', "a text and its findings"),
        (_reason(" ", WAITING), "a reason needs a text"),
        (f"[[reason]]\ntext = 1\nfindings = ['{WAITING[:3]}']\n", "a reason needs a text"),
        ('[[reason]]\ntext = "why"\nfindings = "x"\n', "why needs a list of findings"),
        ('[[reason]]\ntext = "why"\nfindings = [1]\n', "why needs a list of findings"),
        ('[[reason]]\ntext = "why"\nfindings = []\n', "why needs its findings in order"),
        (_reason("why", WAITING, CLASS), "why needs its findings in order"),
        (FITS + _reason("again", WAITING), f"{WAITING} has two reasons"),
        ("[[reason]\n", "Expected"),
    ],
)
def test_a_record_of_another_form_is_refused(
    record: str, message: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Nothing is compared with a record that does not say what it means.

    Parameters
    ----------
    record : str
        The text of the record.
    message : str
        Part of the refusal.
    tmp_path : Path
        The folder of the repository.
    capsys : pytest.CaptureFixture[str]
        What the command prints.
    """
    assert main(_repository(tmp_path, record)) == 2
    printed = capsys.readouterr()
    assert printed.out == ""
    assert printed.err.startswith("dead code: ") and message in printed.err


def test_a_file_that_vulture_cannot_parse_is_no_clean_result(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Vulture then reports the other files only, so its result is not used."""
    assert main(_repository(tmp_path, FITS, "def broken(:\n")) == 2
    assert "Vulture failed: src/unit.py:1: " in capsys.readouterr().err


def test_a_line_that_is_no_finding_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A file name with a line break splits a finding; half of it is not guessed."""
    root = _repository(tmp_path, FITS)
    (root / "src/two\nlines.py").write_text("def alone() -> None:\n    pass\n", encoding="utf-8")
    assert main(root) == 2
    assert capsys.readouterr().err == "dead code: Vulture wrote an unknown line: src/two\n"


def test_a_missing_record_is_named(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Without the record there is nothing to compare with."""
    root = _repository(tmp_path, FITS)
    (root / RECORD).unlink()
    assert main(root) == 2
    assert "dead_code.toml" in capsys.readouterr().err


def test_private_files_of_a_maintainer_are_not_read(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """What Git ignores below ``tools/.internal`` needs no record; its neighbour does."""
    root = _repository(tmp_path, FITS)
    private = root / "tools/.internal/scripts/local.py"
    private.parent.mkdir(parents=True)
    private.write_text(READER, encoding="utf-8")
    assert main(root) == 0
    capsys.readouterr()
    (root / "tools/internal.py").write_text(READER, encoding="utf-8")
    assert main(root) == 1
    errors = capsys.readouterr().err
    assert "tools/internal.py: unused class 'Second'" in errors
    assert ".internal/" not in errors


def test_the_record_of_this_repository_fits() -> None:
    """The command of the quality job accepts the files as they are."""
    completed = subprocess.run(
        [sys.executable, "-m", "tools.check_dead_code"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert completed.stdout.endswith(" findings, each with a reason\n")
