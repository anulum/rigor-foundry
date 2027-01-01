# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the gate for changed Lean definitions
"""Run the gate with commands that need no Lean: those that end, hang, fail or are not there.

What Lean and Lake say about a change is asked in ``test_lean_mutation_gate.py``, which the
workflow ``formal.yml`` runs, because only it installs Lean.
"""

from __future__ import annotations

import os
import shlex
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS

from tools._repository import ROOT
from tools.ci_workflows import read_workflow
from tools.lean_mutation_gate import main

MODEL = "def room (count limit : Nat) : Bool :=\n  count < limit\n"
PASSES = "true"


def _package(root: Path) -> Path:
    """Write a package with one module and the answer of its table, and return its directory."""
    package = root / "package"
    package.mkdir()
    (package / "Model.lean").write_text(MODEL, encoding="utf-8")
    (package / "answer.txt").write_text("  count < limit\n", encoding="utf-8")
    return package


def _gate(package: Path, proofs: str, *more: str, table: str = "") -> int:
    """Measure the one module of a package."""
    answer = ("--table", table, "--expected", "answer.txt") if table else ()
    return main(["--package", str(package), "--proofs", proofs, *answer, *more, "Model.lean"])


def _require_end(process: int) -> None:
    """Require that the process ends."""
    end = time.monotonic() + HANG_GUARD_SECONDS
    while time.monotonic() < end:
        try:
            os.kill(process, 0)
        except ProcessLookupError:
            return
        time.sleep(0.05)
    pytest.fail("a process of the check still runs")


def test_a_change_that_no_command_notices_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The run fails, and the package itself stays as it was.

    Parameters
    ----------
    tmp_path : Path
        Holds the package.
    capsys : pytest.CaptureFixture[str]
        Reads both outputs.
    """
    package = _package(tmp_path)
    assert _gate(package, PASSES) == 1
    output = capsys.readouterr()
    assert output.out == (
        "survived: Model.lean:2 < -> ≤\n"
        "0 caught by a proof, 0 caught by the table, 0 invalid, 1 survived, 0 unknown, "
        "0 without an answer\n"
    )
    assert output.err == "lean mutation gate: no change could be measured\n"
    assert (package / "Model.lean").read_text(encoding="utf-8") == MODEL


def test_a_table_command_that_fails_by_itself_is_no_other_answer(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A lost answer does not say that the definitions compute something else.

    Parameters
    ----------
    tmp_path : Path
        Holds the package.
    capsys : pytest.CaptureFixture[str]
        Reads the result.
    """
    fails_then = "grep -x '  count < limit' Model.lean"
    assert _gate(_package(tmp_path), PASSES, table=fails_then) == 1
    assert capsys.readouterr().out == (
        "without an answer: Model.lean:2 < -> ≤\n"
        "0 caught by a proof, 0 caught by the table, 0 invalid, 0 survived, 0 unknown, "
        "1 without an answer\n"
    )
    assert _gate(tmp_path / "package", PASSES, table="sed -n 2p Model.lean") == 0
    assert capsys.readouterr().out.startswith("caught by the table: Model.lean:2 < -> ≤\n")


@pytest.mark.parametrize("slow", ["proofs", "table"])
def test_a_check_over_its_limit_is_ended_and_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], slow: str
) -> None:
    """Nobody knows whether such a change is noticed, and no process stays behind.

    Parameters
    ----------
    tmp_path : Path
        Holds the package.
    capsys : pytest.CaptureFixture[str]
        Reads the result.
    slow : str
        The check that does not end.
    """
    started = tmp_path / "started"
    script = (
        f"grep -q '≤' Model.lean && {{ sleep {2 * HANG_GUARD_SECONDS} & echo $! > "
        f"{shlex.quote(str(started))}; wait; }}; cat answer.txt"
    )
    hangs = f"sh -c {shlex.quote(script)}"
    proofs, table = (hangs, "") if slow == "proofs" else (PASSES, hangs)
    assert _gate(_package(tmp_path), proofs, "--timeout", "5", table=table) == 1
    assert capsys.readouterr().out.startswith("unknown: Model.lean:2 < -> ≤\n")
    _require_end(int(started.read_text(encoding="utf-8")))


def test_a_process_in_a_session_of_its_own_does_not_hold_the_gate(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """It keeps the output open after the command has ended, and the limit ends the wait.

    Parameters
    ----------
    tmp_path : Path
        Holds the package.
    capsys : pytest.CaptureFixture[str]
        Reads the result.
    """
    started = tmp_path / "started"
    script = (
        f"grep -q '≤' Model.lean || exit 0; setsid sleep {2 * HANG_GUARD_SECONDS} & echo $! > "
        f"{shlex.quote(str(started))}"
    )
    begin = time.monotonic()
    assert _gate(_package(tmp_path), f"sh -c {shlex.quote(script)}", "--timeout", "2") == 1
    assert time.monotonic() - begin < HANG_GUARD_SECONDS
    assert capsys.readouterr().out.startswith("unknown: Model.lean:2 < -> ≤\n")
    os.kill(int(started.read_text(encoding="utf-8")), signal.SIGKILL)


@pytest.mark.parametrize("command", [" ", "''", "'lean"])
@pytest.mark.parametrize("check", ["proofs", "table"])
def test_a_check_without_a_program_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], check: str, command: str
) -> None:
    """Nothing is measured, and the run does not end with the status of a survivor.

    Parameters
    ----------
    tmp_path : Path
        Holds the package.
    capsys : pytest.CaptureFixture[str]
        Reads both outputs.
    check : str
        Which of the two checks it is.
    command : str
        Its command line.
    """
    proofs, table = (command, "") if check == "proofs" else (PASSES, command)
    assert _gate(_package(tmp_path), proofs, table=table) == 2
    output = capsys.readouterr()
    assert output.out == ""
    assert output.err.startswith("lean mutation gate: ")


@pytest.mark.parametrize("limit", ["0", "-1", "nan", "inf"])
def test_a_limit_is_a_positive_number(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], limit: str
) -> None:
    """A run without a limit could hang, and one without time would measure nothing.

    Parameters
    ----------
    tmp_path : Path
        Holds the package.
    capsys : pytest.CaptureFixture[str]
        Reads the error.
    limit : str
        What the option says.
    """
    with pytest.raises(SystemExit) as refused:
        _gate(_package(tmp_path), PASSES, "--timeout", limit)
    assert refused.value.code == 2
    assert "a positive number of seconds" in capsys.readouterr().err


def test_an_answer_that_is_no_text_is_no_answer(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A lost byte must not read like the sign that stands for it in the expected file.

    Parameters
    ----------
    tmp_path : Path
        Holds the package.
    capsys : pytest.CaptureFixture[str]
        Reads the error.
    """
    package = _package(tmp_path)
    (package / "output").write_bytes(b"\xff")
    (package / "answer.txt").write_text("\ufffd", encoding="utf-8")
    assert _gate(package, PASSES, table="cat output") == 2
    assert "can't decode" in capsys.readouterr().err


def test_the_expected_answer_is_a_file_of_the_package(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A link could name an answer that nobody committed.

    Parameters
    ----------
    tmp_path : Path
        Holds the package and the other file.
    capsys : pytest.CaptureFixture[str]
        Reads the error.
    """
    package = _package(tmp_path)
    (package / "answer.txt").rename(tmp_path / "beside")
    (package / "answer.txt").symlink_to(tmp_path / "beside")
    assert _gate(package, PASSES, table="sed -n 2p Model.lean") == 2
    assert "answer.txt is no ordinary file" in capsys.readouterr().err


@pytest.mark.parametrize("form", ["absolute", "above", "link", "linked folder", "folder"])
def test_a_module_that_is_no_ordinary_file_of_the_package_is_not_changed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], form: str
) -> None:
    """A run writes into its copy alone, whatever it is told to change.

    Parameters
    ----------
    tmp_path : Path
        Holds the package.
    capsys : pytest.CaptureFixture[str]
        Reads both outputs.
    form : str
        How the module is named.
    """
    package = _package(tmp_path)
    beside = tmp_path / "beside"
    beside.mkdir()
    (beside / "Other.lean").write_text(MODEL, encoding="utf-8")
    (package / "Linked.lean").symlink_to(beside / "Other.lean")
    (package / "linked").symlink_to(beside)
    (package / "Folder.lean").mkdir()
    module = {
        "absolute": str(package / "Model.lean"),
        "above": "../beside/Other.lean",
        "link": "Linked.lean",
        "linked folder": "linked/Other.lean",
        "folder": "Folder.lean",
    }[form]
    files = [package / "Model.lean", beside / "Other.lean"]
    before = [(path.read_bytes(), path.stat().st_mtime_ns) for path in files]
    assert main(["--package", str(package), "--proofs", PASSES, "Model.lean", module]) == 2
    output = capsys.readouterr()
    assert output.out == ""
    assert module in output.err
    assert [(path.read_bytes(), path.stat().st_mtime_ns) for path in files] == before


def test_a_command_that_fails_without_an_error_of_lean_measures_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A check that always fails would catch every change.

    Parameters
    ----------
    tmp_path : Path
        Holds the package.
    capsys : pytest.CaptureFixture[str]
        Reads both outputs.
    """
    assert _gate(_package(tmp_path), "cat nothing.lean") == 2
    output = capsys.readouterr()
    assert output.out == ""
    assert "cat nothing.lean names no error of Lean:" in output.err


def test_a_wrong_input_is_reported(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """A missing answer, a missing program and half a pair of options end with status 2.

    Parameters
    ----------
    tmp_path : Path
        Holds the package.
    capsys : pytest.CaptureFixture[str]
        Reads the errors.
    """
    package = _package(tmp_path)
    (package / "answer.txt").unlink()
    assert _gate(package, PASSES, table=PASSES) == 2
    assert "answer.txt" in capsys.readouterr().err
    command = ["--package", str(package), "--proofs", str(tmp_path / "nothing"), "Model.lean"]
    assert main(command) == 2
    assert "nothing" in capsys.readouterr().err
    with pytest.raises(SystemExit) as refused:
        main([*command, "--expected", "answer.txt"])
    assert refused.value.code == 2
    assert "belong together" in capsys.readouterr().err


def test_the_program_measures_a_package_by_itself(tmp_path: Path) -> None:
    """The recipe starts the module and reads its exit status.

    Parameters
    ----------
    tmp_path : Path
        Holds the package.
    """
    run = subprocess.run(
        [
            *(sys.executable, "-m", "tools.lean_mutation_gate", "Model.lean"),
            *("--package", str(_package(tmp_path)), "--proofs", PASSES),
        ],
        cwd=ROOT,
        capture_output=True,
        encoding="utf-8",
        check=False,
        timeout=HANG_GUARD_SECONDS,
    )
    assert run.returncode == 1, run.stderr
    assert run.stdout.startswith("survived: Model.lean:2 < -> ≤\n")


def test_the_hosted_job_changes_every_module_of_the_library() -> None:
    """A model that nobody names in the recipe would be measured by nobody."""
    recipe = (ROOT / "Makefile").read_text(encoding="utf-8").split("\nproof-mutants:\n")[1]
    named = {word for word in recipe.split("\n\n")[0].split() if word.endswith(".lean")}
    library = ROOT / "formal/lean/RigorFormal"
    assert named == {f"RigorFormal/{path.name}" for path in library.iterdir()}
    job = read_workflow(ROOT / ".github/workflows/formal.yml")["jobs"]["lean"]
    runs = [step["run"] for step in job["steps"] if "run" in step]
    assert "make proof-mutants PYTHON=python3" in runs


def test_the_job_that_installs_lean_asks_it_for_every_verdict() -> None:
    """The suite leaves that file out, so without this step nobody would run it."""
    job = read_workflow(ROOT / ".github/workflows/formal.yml")["jobs"]["lean"]
    runs = [step["run"] for step in job["steps"] if "run" in step]
    assert runs.index("python3 -m unittest tests/test_lean_mutation_gate.py") > runs.index(
        "make proof-mutants PYTHON=python3"
    )
