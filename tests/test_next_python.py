# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the comparison with the next CPython
"""Compare real reports of pytest, and hold the workflow and the script of the lane."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from xml.parsers import expat

import pytest
import yaml
from hang_guard import HANG_GUARD_SECONDS

from tools._repository import ROOT
from tools.next_python import main, only_on_the_present, outcomes, package_tests

SCRIPT = ROOT / "tools/run_next_python_lane.sh"

COMMON = """\
import unittest

import pytest

def test_passes():
    pass

@pytest.mark.parametrize("value", [1, 2])
def test_values(value):
    assert value != NEXT

def test_is_skipped():
    raise unittest.SkipTest("not here")
"""


def _report(folder: Path, files: dict[str, str]) -> Path:
    """Run pytest in a folder of its own for each file, and return where the reports are."""
    folder.mkdir()
    command = [sys.executable, "-m", "pytest", "-p", "no:cacheprovider", "--rootdir", str(folder)]
    for part, (name, text) in enumerate(files.items()):
        (folder / name).write_text(text, encoding="utf-8")
        subprocess.run(
            [*command, "--junitxml", f"tests-{part}.xml", str(folder / name)],
            cwd=folder,
            capture_output=True,
            check=False,
            timeout=HANG_GUARD_SECONDS,
        )
    return folder


def test_only_a_test_that_passes_on_the_present_version_alone_counts(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A file that needs a missing package ends the same way in both runs, and so does a skip."""
    lacking = {"test_lacking.py": "import a_package_without_a_release\n"}
    present = _report(tmp_path / "present", {"test_common.py": "NEXT = 0\n" + COMMON, **lacking})
    following = _report(tmp_path / "next", {"test_common.py": "NEXT = 2\n" + COMMON, **lacking})
    assert main(["compare", str(present), str(present)]) == 0
    assert capsys.readouterr().out == (
        "3 tests passed on both versions.\n2 did not pass on the present one.\n"
        "0 passed only on the present one.\n"
    )
    assert main(["compare", str(present), str(following)]) == 1
    assert capsys.readouterr().out == (
        "2 tests passed on both versions.\n2 did not pass on the present one.\n"
        "1 passed only on the present one.\n  test_common::test_values[2]\n"
    )
    assert main(["compare", str(following), str(present)]) == 0


def test_a_run_that_shows_nothing_is_no_success(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Without one test that passed on both versions the lane says so and fails."""
    report = _report(tmp_path / "run", {"test_lacking.py": "import a_package_without_a_release\n"})
    assert main(["compare", str(report), str(report)]) == 2
    assert capsys.readouterr().err == ("no test passed on both versions, so nothing was shown\n")


def test_a_test_that_is_missing_on_the_next_version_did_not_pass() -> None:
    """A file that only the next version cannot import takes its tests with it."""
    present = outcomes(
        b'<testsuites><testsuite><testcase classname="a" name="one"/>'
        b'<testcase classname="a" name="two"><system-out>x</system-out></testcase>'
        b'<testcase classname="a" name="two"><error/></testcase></testsuite></testsuites>'
    )
    assert present == {"a::one": True, "a::two": False}
    assert only_on_the_present(present, {}) == ["a::one"]


def test_a_report_with_a_document_type_or_a_broken_one_is_refused() -> None:
    """Neither an entity nor half of a report is read."""
    with pytest.raises(ValueError, match="JUnit document type refused"):
        outcomes(b'<!DOCTYPE a [<!ENTITY b "c">]><a>&b;</a>')
    with pytest.raises(expat.ExpatError):
        outcomes(b"<testsuites>")


@pytest.mark.parametrize(
    ("text", "chosen"),
    [
        ("from rigor_foundry.trust import k\n", True),
        ("import rigor_foundry\n", True),
        ("def test_f():\n    import rigor_foundry.trust\n", True),
        ("from rigor_foundry import trust\nfrom tools import audit\n", False),
        ("from rigor_foundry import trust\nimport tools.audit\n", False),
        ("import json\n", False),
        ("from . import rigor_foundry\n", False),
    ],
)
def test_the_tests_of_the_package_are_chosen(tmp_path: Path, text: str, chosen: bool) -> None:
    """A program of the repository needs tools that are not in the environment of the lane.

    Parameters
    ----------
    tmp_path : Path
        The repository.
    text : str
        The test file.
    chosen : bool
        Whether the lane runs it.
    """
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests/test_one.py").write_text(text, encoding="utf-8")
    assert package_tests(tmp_path) == (["tests/test_one.py"] if chosen else [])


@pytest.mark.parametrize("options", [[], ["-S"]], ids=["with packages", "without packages"])
def test_the_command_prints_the_files_before_anything_is_installed(options: list[str]) -> None:
    """The script of the lane reads this list with a Python that has no packages.

    Parameters
    ----------
    options : list[str]
        The options of the interpreter; ``-S`` leaves the installed packages out.
    """
    completed = subprocess.run(
        [sys.executable, *options, "-m", "tools.next_python", "tests"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
        timeout=HANG_GUARD_SECONDS,
    )
    files = completed.stdout.splitlines()
    assert files == package_tests()
    assert "tests/test_condition_language.py" in files
    assert "tests/test_next_python.py" not in files


def test_the_job_gives_the_script_a_prerelease() -> None:
    """The next version does not become the Python of the job itself."""
    path = ROOT / ".github/workflows/compatibility.yml"
    steps = yaml.safe_load(path.read_text(encoding="utf-8"))["jobs"]["next-python"]["steps"]
    versions = [step["with"] for step in steps if "python-version" in step.get("with", {})]
    assert versions[0] == {"python-version": "3.16.0-alpha.3", "update-environment": False}
    assert str(versions[1]["python-version"]).startswith("3.15.")
    (run,) = [step for step in steps if "run_next_python_lane.sh" in step.get("run", "")]
    assert run["env"] == {"NEXT_PYTHON": "${{ steps.next.outputs.python-path }}"}


@pytest.mark.parametrize(
    ("arguments", "message"),
    [([], "usage: run_next_python_lane.sh"), (["folder"], "name the next Python")],
)
def test_the_script_names_a_missing_argument(
    tmp_path: Path, arguments: list[str], message: str
) -> None:
    """It stops before it makes a folder.

    Parameters
    ----------
    tmp_path : Path
        The folder in which the script starts.
    arguments : list[str]
        What the caller gives.
    message : str
        What the script answers.
    """
    completed = subprocess.run(
        ["/usr/bin/env", "bash", str(SCRIPT), *arguments],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        timeout=HANG_GUARD_SECONDS,
    )
    assert completed.returncode != 0
    assert message in completed.stderr
    assert list(tmp_path.iterdir()) == []
