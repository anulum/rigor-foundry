# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — mutation testing of chosen modules against recorded floors
"""Change chosen modules and require that their own tests notice.

A target in ``tools/mutation_targets.toml`` names one module, the tests that guard it and the
smallest accepted share of noticed changes. The files of ``HEAD`` are exported to temporary
directories and each mutant is written there, so the checkout is only read and work that is
not committed is not measured. Four mutants run at a time, each in a directory of its own.
It needs a POSIX system.

A mutant is killed only when a test fails. It survives when the tests pass, is invalid when
they cannot run, and is unknown when they exceed the time limit or die. The share is
``killed / (killed + survived + unknown)``. A target fails when its share is below the floor
or when its tests do not pass without a mutant.

The method and the form of the targets come from ``tools/mutation_gate.py`` of SYNAPSE
CHANNEL.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import tomllib
from collections import Counter
from collections.abc import Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from fractions import Fraction
from pathlib import Path
from queue import SimpleQueue
from typing import Final

from tools._repository import ROOT, RepositoryError, run
from tools.module_mutants import ModuleMutant, module_mutants

TARGETS: Final = "tools/mutation_targets.toml"
AT_ONCE: Final = 4
"""Mutants that run at the same time; a hosted Linux machine has four processors."""
_POLL_SECONDS: Final = 0.05
KILLED: Final = "killed"
SURVIVED: Final = "survived"
INVALID: Final = "invalid"
UNKNOWN: Final = "unknown"


class TargetError(ValueError):
    """The configuration does not describe targets that can be measured."""


@dataclass(frozen=True)
class Target:
    """One module, the tests that guard it and the smallest accepted share."""

    name: str
    module: str
    tests: tuple[str, ...]
    floor: Fraction
    timeout: int


@dataclass(frozen=True)
class Reading:
    """What the tests made of one mutant."""

    line: int
    change: str
    status: str


@dataclass(frozen=True)
class TargetReport:
    """The readings of one target and whether it holds its floor."""

    name: str
    module: str
    passed: bool
    detail: str
    readings: tuple[Reading, ...]


def _text(entry: Mapping[str, object], key: str) -> str:
    """Return one text of a target."""
    value = entry.get(key)
    if not isinstance(value, str) or not value:
        raise TargetError(f"a target needs the text {key!r}")
    return value


def _tests(entry: Mapping[str, object], name: str) -> tuple[str, ...]:
    """Return the test files of a target."""
    value = entry.get("tests")
    names = value if isinstance(value, list) else []
    tests = tuple(item for item in names if isinstance(item, str) and item)
    if not tests or len(tests) != len(names):
        raise TargetError(f"target {name!r} needs a list of tests")
    return tests


def _floor(entry: Mapping[str, object], name: str) -> Fraction:
    """Return the floor of a target as an exact share between 0 and 1."""
    try:
        floor = Fraction(_text(entry, "floor"))
    except (ValueError, ZeroDivisionError) as error:
        raise TargetError(f"target {name!r} needs a floor such as '41/43'") from error
    if not 0 < floor <= 1:
        raise TargetError(f"target {name!r} has a floor outside 0 to 1")
    return floor


def _target(entry: object, root: Path) -> Target:
    """Return one target after checking that its files exist."""
    if not isinstance(entry, dict):
        raise TargetError("each target is a table")
    name = _text(entry, "name")
    module = _text(entry, "module")
    tests = _tests(entry, name)
    missing = [path for path in (module, *tests) if not (root / path).is_file()]
    if missing:
        raise TargetError(f"target {name!r} names a file that does not exist: {missing[0]}")
    timeout = entry.get("timeout")
    if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout < 1:
        raise TargetError(f"target {name!r} needs a timeout in whole seconds")
    return Target(name, module, tests, _floor(entry, name), timeout)


def load_targets(root: Path) -> tuple[Target, ...]:
    """Read the targets of a repository.

    Parameters
    ----------
    root : Path
        Repository that holds ``tools/mutation_targets.toml``, the modules and the tests.

    Returns
    -------
    tuple[Target, ...]
        The targets in the order of the file.

    Raises
    ------
    TargetError
        If the file cannot be read, names no target, repeats a name or describes a target
        that cannot be measured.
    """
    try:
        document = tomllib.loads((root / TARGETS).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise TargetError(f"the targets cannot be read: {error}") from error
    entries = document.get("target")
    if not isinstance(entries, list) or not entries:
        raise TargetError("the configuration names no target")
    targets = tuple(_target(entry, root) for entry in entries)
    repeated = [
        name for name, count in Counter(item.name for item in targets).items() if count > 1
    ]
    if repeated:
        raise TargetError(f"the configuration repeats the target {repeated[0]!r}")
    return targets


@contextmanager
def _exported_heads(root: Path) -> Iterator[tuple[Path, ...]]:
    """Yield temporary directories that each hold the files of ``HEAD``."""
    with tempfile.TemporaryDirectory(prefix="rigor-mutants-") as scratch:
        archive = Path(scratch) / "head.tar"
        made = run("git", "archive", "--format=tar", f"--output={archive}", "HEAD", cwd=root)
        if made.returncode != 0:
            raise RepositoryError(f"cannot export HEAD: {made.stderr.strip()}")
        works = tuple(Path(scratch) / f"tree-{number}" for number in range(AT_ONCE))
        for work in works:
            with tarfile.open(archive, mode="r:") as files:
                files.extractall(work, filter="data")
        yield works


def _status(work: Path, target: Target, stopped: threading.Event) -> str:
    """Run the tests of a target in ``work`` until ``stopped``; the first failure decides."""
    paths = os.pathsep.join(str(path) for path in (work / "src", work, work / "tests"))
    command = [
        sys.executable,
        "-m",
        "pytest",
        "-p",
        "no:cacheprovider",
        "-p",
        "no:cov",
        "-q",
        "-x",
    ]
    # The tests get a session of their own, so that a timeout or an interrupt ends all of it.
    # Nobody reads their output: a pipe would stay open as long as one of them lives.
    with subprocess.Popen(
        [*command, *target.tests],
        cwd=work,
        env=os.environ | {"PYTHONPATH": paths, "PYTHONDONTWRITEBYTECODE": "1"},
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    ) as tests:
        end = time.monotonic() + target.timeout
        try:
            while (code := tests.poll()) is None:
                if stopped.wait(_POLL_SECONDS) or time.monotonic() > end:
                    return UNKNOWN
        finally:
            if tests.returncode is None:
                os.killpg(tests.pid, signal.SIGKILL)
    if code < 0:
        return UNKNOWN
    return {0: SURVIVED, 1: KILLED}.get(code, INVALID)


def _readings(target: Target, works: Sequence[Path], stopped: threading.Event) -> list[Reading]:
    """Run the tests against each mutant, one mutant at a time in each directory."""
    free: SimpleQueue[Path] = SimpleQueue()
    for work in works:
        free.put(work)

    def reading(mutant: ModuleMutant) -> Reading:
        work = free.get()
        try:
            (work / target.module).write_text(mutant.source, encoding="utf-8")
            return Reading(mutant.line, mutant.change, _status(work, target, stopped))
        finally:
            free.put(work)

    source = (works[0] / target.module).read_text(encoding="utf-8")
    with ThreadPoolExecutor(len(works)) as pool:
        try:
            return list(pool.map(reading, module_mutants(source)))
        finally:
            # After an interrupt or an error the other mutants have to end as well.
            stopped.set()


def _judge(target: Target, readings: tuple[Reading, ...]) -> TargetReport:
    """Compare the share of killed mutants with the floor."""
    counts = Counter(reading.status for reading in readings)
    counted = counts[KILLED] + counts[SURVIVED] + counts[UNKNOWN]
    if counted == 0:
        return TargetReport(target.name, target.module, False, "no mutant could be run", readings)
    share = Fraction(counts[KILLED], counted)
    detail = f"killed {counts[KILLED]}/{counted}, floor {target.floor}, invalid {counts[INVALID]}"
    return TargetReport(target.name, target.module, share >= target.floor, detail, readings)


def run_target(root: Path, target: Target) -> TargetReport:
    """Run the tests of a target against each mutant of its module.

    Parameters
    ----------
    root : Path
        Checkout whose ``HEAD`` is measured.
    target : Target
        Module, tests, floor and time limit.

    Returns
    -------
    TargetReport
        One reading for each mutant, or none when the tests do not pass without a mutant.
    """
    stopped = threading.Event()
    with _exported_heads(root) as works:
        if _status(works[0], target, stopped) != SURVIVED:
            detail = "the tests do not pass without a mutant"
            return TargetReport(target.name, target.module, False, detail, ())
        readings = _readings(target, works, stopped)
    return _judge(target, tuple(readings))


def _render(report: TargetReport) -> str:
    """Return the result of a target and each mutant that was not killed."""
    lines = [f"{'pass' if report.passed else 'FAIL'} {report.name}: {report.detail}"]
    lines += [
        f"  {reading.status} {report.module}:{reading.line} {reading.change}"
        for reading in report.readings
        if reading.status != KILLED
    ]
    return "\n".join(lines)


def _selected(targets: Sequence[Target], names: Sequence[str]) -> tuple[Target, ...]:
    """Return the named targets, or all of them when none is named."""
    unknown = sorted(set(names) - {target.name for target in targets})
    if unknown:
        raise TargetError(f"the configuration has no target {unknown[0]!r}")
    return tuple(target for target in targets if not names or target.name in names)


def main(argv: Sequence[str] | None = None) -> int:
    """Run the chosen targets.

    Parameters
    ----------
    argv : Sequence[str] | None, default=None
        Arguments of the command, or those of the process.

    Returns
    -------
    int
        0 when every target holds its floor, 1 when one does not, 2 when the input is wrong.
    """
    parser = argparse.ArgumentParser(description="Mutation testing against recorded floors.")
    parser.add_argument("--target", action="append", default=[], help="run only this target")
    parser.add_argument("--report", type=Path, help="directory for one JSON report per target")
    parser.add_argument("--root", type=Path, default=ROOT, help="checkout to measure")
    arguments = parser.parse_args(argv)
    passed = True
    try:
        for target in _selected(load_targets(arguments.root), arguments.target):
            report = run_target(arguments.root, target)
            passed = passed and report.passed
            print(_render(report), flush=True)
            if arguments.report is not None:
                arguments.report.mkdir(parents=True, exist_ok=True)
                text = json.dumps(asdict(report), indent=2, ensure_ascii=False) + "\n"
                (arguments.report / f"{target.name}.json").write_text(text, encoding="utf-8")
    except (TargetError, RepositoryError) as error:
        print(f"mutation gate: {error}", file=sys.stderr)
        return 2
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
