# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of mutation testing against recorded floors
"""Run the gate on real repositories with real tests."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from collections.abc import Callable, Mapping
from dataclasses import FrozenInstanceError
from fractions import Fraction
from pathlib import Path

import pytest
import yaml
from hang_guard import HANG_GUARD_SECONDS
from repository_audit_git_repository import GitRepository

from tools._repository import ROOT
from tools.ci_workflows import read_workflow
from tools.module_mutants import module_mutants
from tools.mutation_gate import (
    TARGETS,
    Reading,
    Target,
    TargetError,
    TargetReport,
    load_targets,
    main,
    run_target,
)

_ROOM = "def has_room(count: int, limit: int) -> bool:\n    return count < limit\n"
_WEAK = "from room import has_room\n\n\ndef test_room():\n    assert has_room(1, 5)\n"
_STRONG = _WEAK + "    assert not has_room(5, 5)\n"
_BELOW = "def has_room(count, limit):\n    return count < limit and not count > limit\n"
"""A module with four mutants; the tests below notice all but the last one."""
_SEEN = "(has_room(5, 5), has_room(1, 5), has_room(5, 1)) == (False, True, False)"
_TARGET = (
    '[[target]]\nname = "room"\nmodule = "src/room.py"\n'
    'tests = ["tests/test_room.py"]\nfloor = "1/1"\ntimeout = 120\n'
)


def _repository(root: Path, files: Mapping[str, str]) -> GitRepository:
    """Commit ``files`` to a new repository."""
    repository = GitRepository.create(root / "repository")
    for name, text in files.items():
        repository.write_text(name, text)
    repository.commit()
    return repository


def _room(root: Path, test: str, module: str = _ROOM) -> GitRepository:
    """Commit one module, one test file and one target."""
    files = {"src/room.py": module, "tests/test_room.py": test, TARGETS: _TARGET}
    return _repository(root, files)


def test_a_target_and_its_result_cannot_be_changed_afterwards() -> None:
    """What was measured is what the report shows."""
    target = Target("room", "src/room.py", ("tests/test_room.py",), Fraction(1), 120)
    reading = Reading(1, "Lt -> LtE", "killed")
    report = TargetReport("room", "src/room.py", True, "killed 1/1", (reading,))
    for record, field in ((target, "floor"), (reading, "status"), (report, "passed")):
        with pytest.raises(FrozenInstanceError):
            setattr(record, field, None)


def _wait_for(state: Callable[[], bool], otherwise: str) -> None:
    """Wait until ``state`` holds, or fail the test with ``otherwise``."""
    end = time.monotonic() + HANG_GUARD_SECONDS
    while not state():
        if time.monotonic() > end:
            pytest.fail(otherwise)
        time.sleep(0.05)


def _require_end(process: int) -> None:
    """Require that the process ends."""

    def ended() -> bool:
        try:
            os.kill(process, 0)
        except ProcessLookupError:
            return True
        return False

    _wait_for(ended, "the process of the test still runs")


def test_a_weak_test_lets_a_mutant_survive_and_the_target_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The survivor is named, and the checkout stays as it was.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository and the reports.
    capsys : pytest.CaptureFixture[str]
        Captures the result.
    """
    repository = _room(tmp_path, _WEAK)
    folder = tmp_path / "out" / "reports"
    assert main(["--root", str(repository.root), "--report", str(folder)]) == 1
    assert capsys.readouterr().out == (
        "FAIL room: killed 0/1, floor 1, invalid 0\n  survived src/room.py:2 Lt -> LtE\n"
    )
    saved = json.loads((folder / "room.json").read_text(encoding="utf-8"))
    assert saved["passed"] is False
    assert saved["readings"] == [{"line": 2, "change": "Lt -> LtE", "status": "survived"}]
    assert repository.git_command("status", "--porcelain").stdout == ""


def test_a_test_of_the_boundary_kills_the_mutant(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The commit is measured, not the working tree, and the report's folder may exist.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository and the report.
    capsys : pytest.CaptureFixture[str]
        Captures the result.
    """
    repository = _room(tmp_path, _STRONG)
    repository.write_text("tests/test_room.py", _WEAK)
    options = ["--target", "room", "--report", str(tmp_path)]
    assert main(["--root", str(repository.root), *options]) == 0
    assert capsys.readouterr().out == "pass room: killed 1/1, floor 1, invalid 0\n"
    assert json.loads((tmp_path / "room.json").read_text(encoding="utf-8"))["passed"] is True


def test_a_run_without_a_folder_writes_no_report(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The result is printed all the same.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    capsys : pytest.CaptureFixture[str]
        Captures the result.
    """
    repository = _room(tmp_path, _STRONG)
    assert main(["--root", str(repository.root)]) == 0
    assert capsys.readouterr().out == "pass room: killed 1/1, floor 1, invalid 0\n"
    assert not list(tmp_path.rglob("room.json"))


def test_tests_that_fail_without_a_mutant_fail_the_target(tmp_path: Path) -> None:
    """No mutant is tried, because every one would seem killed.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    root = _room(tmp_path, _STRONG + "    assert has_room(9, 5)\n").root
    (target,) = load_targets(root)
    report = run_target(root, target)
    assert (report.passed, report.readings) == (False, ())
    assert report.detail == "the tests do not pass without a mutant"


def test_a_mutant_that_never_ends_is_unknown_and_leaves_no_process(tmp_path: Path) -> None:
    """The time limit is not a kill, and it ends what the tests have started.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository and the number of the process.
    """
    note = tmp_path / "process"
    module = (
        "import os, pathlib\n\n\ndef wait(ready: bool) -> None:\n"
        f"    pathlib.Path({str(note)!r}).write_text(str(os.getpid()))\n"
        "    while not ready:\n        pass\n"
    )
    test = (
        "import subprocess, sys\n\n\ndef test_wait():\n"
        "    subprocess.run([sys.executable, '-c', 'import room; room.wait(True)'], check=True)\n"
    )
    root = _room(tmp_path, test, module).root
    target = Target("room", "src/room.py", ("tests/test_room.py",), Fraction(1), 20)
    report = run_target(root, target)
    assert [reading.status for reading in report.readings] == ["unknown"]
    assert (report.passed, report.detail) == (False, "killed 0/1, floor 1, invalid 0")
    _require_end(int(note.read_text(encoding="utf-8")))


def test_mutants_run_beside_each_other(tmp_path: Path) -> None:
    """The tests of a mutant wait for those of another one, so alone they would never end.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository and the numbers of the processes that met.
    """
    met = tmp_path / "met"
    met.mkdir()
    test = (
        "import os, pathlib, time\nfrom room import has_room\n\n\ndef test_room():\n"
        f"    if {_SEEN}:\n        return\n"
        f"    met = pathlib.Path({str(met)!r})\n"
        "    (met / str(os.getpid())).touch()\n"
        "    while len(list(met.iterdir())) < 3:\n        time.sleep(0.05)\n"
        "    raise AssertionError\n"
    )
    root = _room(tmp_path, test, _BELOW).root
    target = Target("room", "src/room.py", ("tests/test_room.py",), Fraction(3, 4), 120)
    report = run_target(root, target)
    assert [(reading.change, reading.status) for reading in report.readings] == [
        ("And -> Or", "killed"),
        ("Lt -> LtE", "killed"),
        ("Not -> removed", "killed"),
        ("Gt -> GtE", "survived"),
    ]
    assert (report.passed, report.detail) == (True, "killed 3/4, floor 3/4, invalid 0")


@pytest.mark.parametrize("whose", ["the module", "each mutant"])
def test_an_interrupt_ends_the_tests_as_well(tmp_path: Path, whose: str) -> None:
    """The tests have a session of their own, so the terminal does not reach them.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository and the numbers of the processes.
    whose : str
        Whether the tests hang without a mutant or only with one.
    """
    notes = tmp_path / "processes"
    notes.mkdir()
    test = (
        "import os, pathlib, time\nfrom room import has_room\n\n\ndef test_wait():\n"
        f"    if {whose == 'each mutant'} and {_SEEN}:\n        return\n"
        f"    (pathlib.Path({str(notes)!r}) / str(os.getpid())).touch()\n"
        "    while True:\n        time.sleep(1)\n"
    )
    root = _room(tmp_path, test, _BELOW).root
    hanging = 1 if whose == "the module" else 3
    # A shell starts background work with interrupts ignored, and Python keeps that.
    program = (
        "import signal; signal.signal(signal.SIGINT, signal.default_int_handler); "
        "from tools.mutation_gate import main; main()"
    )
    command = [sys.executable, "-c", program, "--root", str(root)]
    with subprocess.Popen(command, cwd=ROOT, stderr=subprocess.PIPE) as gate:
        try:
            _wait_for(lambda: len(list(notes.iterdir())) >= hanging, "the tests never began")
            gate.send_signal(signal.SIGINT)
            _, errors = gate.communicate(timeout=HANG_GUARD_SECONDS)
        finally:
            gate.kill()
    assert errors.rstrip().endswith(b"KeyboardInterrupt")
    for note in notes.iterdir():
        _require_end(int(note.name))


def test_a_mutant_whose_tests_die_is_unknown(tmp_path: Path) -> None:
    """A run without a result is no kill.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    module = "import os\n\n\ndef live(ready):\n    return ready or os.kill(os.getpid(), 9)\n"
    test = "from room import live\n\n\ndef test_live():\n    assert live(True)\n"
    root = _room(tmp_path, test, module).root
    (target,) = load_targets(root)
    report = run_target(root, target)
    assert [(item.change, item.status) for item in report.readings] == [
        ("Or -> And", "unknown"),
        ("9 -> 10", "survived"),
    ]


def test_a_module_that_no_mutant_can_load_fails_the_target(tmp_path: Path) -> None:
    """Mutants that stop the collection are invalid, and nothing is measured.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    module = "READY = not False\nif not READY:\n    raise RuntimeError\n"
    test = "import room\n\n\ndef test_state():\n    assert room.READY\n"
    root = _room(tmp_path, test, module).root
    (target,) = load_targets(root)
    report = run_target(root, target)
    assert {reading.status for reading in report.readings} == {"invalid"}
    assert (report.passed, report.detail) == (False, "no mutant could be run")


@pytest.mark.parametrize(
    ("before", "after", "reason"),
    [
        (_TARGET, "target = [", "cannot be read"),
        (_TARGET, "", "names no target"),
        (_TARGET, "target = []", "names no target"),
        (_TARGET, "target = [1]", "is a table"),
        (_TARGET, _TARGET + _TARGET, "repeats the target 'room'"),
        ('name = "room"\n', "", "needs the text 'name'"),
        ('name = "room"\n', 'name = ""\n', "needs the text 'name'"),
        ('["tests/test_room.py"]', "[]", "needs a list of tests"),
        ('["tests/test_room.py"]', '["tests/test_room.py", 1]', "needs a list of tests"),
        ("test_room.py", "test_hall.py", "does not exist: tests/test_hall.py"),
        ("1/1", "most", "needs a floor"),
        ("1/1", "3/0", "needs a floor"),
        ("1/1", "0", "outside 0 to 1"),
        ("1/1", "5/4", "outside 0 to 1"),
        ("= 120", "= true", "whole seconds"),
        ("= 120", "= 0", "whole seconds"),
        ("= 120", "= 1.5", "whole seconds"),
    ],
)
def test_targets_that_cannot_be_measured_are_refused(
    tmp_path: Path, before: str, after: str, reason: str
) -> None:
    """The reason names what is wrong.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    before : str
        Text of a good configuration.
    after : str
        What stands there instead.
    reason : str
        Part of the message.
    """
    repository = _room(tmp_path, _STRONG)
    repository.write_text(TARGETS, _TARGET.replace(before, after))
    with pytest.raises(TargetError, match=reason):
        load_targets(repository.root)


def test_one_second_is_the_shortest_limit(tmp_path: Path) -> None:
    """The limit just above a refused one is taken as it stands.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    repository = _room(tmp_path, _STRONG)
    repository.write_text(TARGETS, _TARGET.replace("= 120", "= 1"))
    (target,) = load_targets(repository.root)
    assert target.timeout == 1


def test_a_wrong_input_has_its_own_status(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """An unknown name and a repository without a commit are no failures of a target.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    capsys : pytest.CaptureFixture[str]
        Captures the reason.
    """
    repository = GitRepository.create(tmp_path / "repository")
    for name, text in {
        "src/room.py": _ROOM,
        "tests/test_room.py": _WEAK,
        TARGETS: _TARGET,
    }.items():
        repository.write_text(name, text)
    assert main(["--root", str(repository.root), "--target", "hall"]) == 2
    assert capsys.readouterr().err == "mutation gate: the configuration has no target 'hall'\n"
    assert main(["--root", str(repository.root)]) == 2
    assert capsys.readouterr().err.startswith("mutation gate: cannot export HEAD: ")


def test_the_command_reports_its_status_to_the_shell(tmp_path: Path) -> None:
    """A workflow step sees that the targets cannot be read.

    Parameters
    ----------
    tmp_path : Path
        A directory without targets.
    """
    completed = subprocess.run(
        [sys.executable, "-m", "tools.mutation_gate", "--root", str(tmp_path)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        timeout=HANG_GUARD_SECONDS,
    )
    assert completed.returncode == 2
    assert completed.stderr.startswith("mutation gate: the targets cannot be read")


def test_each_target_of_this_repository_has_mutants_and_tests_that_import_it() -> None:
    """A target whose tests never load the module would measure nothing."""
    for target in load_targets(ROOT):
        assert module_mutants((ROOT / target.module).read_text(encoding="utf-8")), target.name
        module = Path(target.module).stem
        for test in target.tests:
            assert module in (ROOT / test).read_text(encoding="utf-8"), (target.name, test)


def test_the_workflow_runs_every_target() -> None:
    """The gate runs without a choice of targets and keeps its reports."""
    path = ROOT / ".github/workflows/mutation.yml"
    job = yaml.safe_load(path.read_text(encoding="utf-8"))["jobs"]["targets"]
    commands = [step["run"] for step in job["steps"] if "tools.mutation_gate" in str(step)]
    assert commands == ['python -m tools.mutation_gate --report "$RUNNER_TEMP/mutation"']


def test_a_change_of_each_tool_that_the_gate_loads_starts_the_workflow() -> None:
    """Without its path a changed tool would wait for the weekly run."""
    completed = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys, tools.mutation_gate\n"
            "print(*(name for name in sys.modules if name.startswith('tools.')))",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
        timeout=HANG_GUARD_SECONDS,
    )
    loaded = {name.replace(".", "/") + ".py" for name in completed.stdout.split()}
    assert "tools/module_mutants.py" in loaded
    paths = read_workflow(ROOT / ".github/workflows/mutation.yml")["on"]["push"]["paths"]
    assert loaded <= set(paths)


def test_a_change_of_each_measured_module_and_of_its_tests_starts_the_workflow() -> None:
    """A test that got weaker, or the repair of one, would wait for the weekly run as well."""
    paths = read_workflow(ROOT / ".github/workflows/mutation.yml")["on"]["push"]["paths"]
    measured = {path for target in load_targets(ROOT) for path in (target.module, *target.tests)}
    assert measured <= set(paths)
