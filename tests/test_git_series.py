# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of many Git commands under one proof
"""Replace the real program before, between and after the commands of a series."""

from __future__ import annotations

import shutil
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS

from rigor_foundry.git_provenance import GitRunner, GitTrustPolicy

REPLACED = "trusted Git executable was replaced after provenance capture"


@pytest.fixture
def program(tmp_path: Path) -> Path:
    """Copy the real Git into a folder of its own.

    Parameters
    ----------
    tmp_path : Path
        Owned directory of the test.
    """
    folder = tmp_path / "tools"
    folder.mkdir()
    return Path(shutil.copy2("/usr/bin/git", folder / "git"))


def _runner(program: Path) -> GitRunner:
    """Trust only the copied program."""
    return GitRunner(GitTrustPolicy(trusted_roots=(str(program.parent),)))


def _bytes_read() -> int:
    """Return how many bytes this process has read from files and pipes."""
    return int(Path("/proc/self/io").read_text(encoding="ascii").split()[1])


def _replace(program: Path, started: Path) -> None:
    """Put another program in the place of Git, which leaves a trace when it runs."""
    other = program.with_name("other")
    other.write_text(f"#!/bin/sh\n: > '{started}'\n", encoding="utf-8")
    other.chmod(0o755)
    other.replace(program)


def test_a_series_hashes_the_program_once_at_each_end(program: Path) -> None:
    """Twenty commands read the program twice, and a command of its own reads it twice too."""
    runner = _runner(program)
    size = program.stat().st_size
    before = _bytes_read()
    with runner.series():
        for _ in range(20):
            assert runner.run(program.parent, "--version").stdout.startswith(b"git version")
        with runner.series():
            runner.run(program.parent, "--version")
    between = _bytes_read()
    assert 2 * size < between - before < 3 * size
    runner.run(program.parent, "--version")
    assert 2 * size < _bytes_read() - between < 3 * size


def test_a_program_replaced_between_two_commands_never_runs(program: Path, tmp_path: Path) -> None:
    """The next command refuses before it starts anything, and so does the end."""
    runner = _runner(program)
    started = tmp_path / "started"
    with pytest.raises(RuntimeError, match=REPLACED) as refused, runner.series():
        runner.run(program.parent, "--version")
        _replace(program, started)
        with pytest.raises(RuntimeError, match=REPLACED):
            runner.run(program.parent, "--version")
        raise LookupError("the error of the block")
    assert isinstance(refused.value.__context__, LookupError)
    assert not started.exists()


@pytest.mark.parametrize("change", ("another", "touched", "linked", "missing"))
def test_a_change_after_the_last_command_refuses_the_series(
    program: Path, tmp_path: Path, change: str
) -> None:
    """What the commands gave is lost when the end finds another program."""
    runner = _runner(program)
    with pytest.raises(RuntimeError, match=r"trusted Git executable|single-link"), runner.series():
        runner.run(program.parent, "--version")
        if change == "another":
            _replace(program, tmp_path / "started")
        elif change == "touched":
            program.touch()
        elif change == "linked":
            program.with_name("second").hardlink_to(program)
        else:
            program.unlink()


def test_a_series_needs_the_program_of_the_runner_at_its_start(
    program: Path, tmp_path: Path
) -> None:
    """Nothing in the block runs when the program was replaced before it."""
    runner = _runner(program)
    _replace(program, tmp_path / "started")
    with pytest.raises(RuntimeError, match=REPLACED), runner.series():
        raise AssertionError("the block was entered")


def test_a_series_ends_with_its_block_and_keeps_its_error(program: Path) -> None:
    """After an error of the caller each command has its own proof again."""
    runner = _runner(program)
    with pytest.raises(LookupError, match="of the caller"), runner.series():
        raise LookupError("of the caller")
    before = _bytes_read()
    runner.run(program.parent, "--version")
    assert _bytes_read() - before > 2 * program.stat().st_size


def test_another_thread_keeps_the_full_proof(program: Path) -> None:
    """The series belongs to the thread that began it."""
    runner = _runner(program)
    with runner.series(), ThreadPoolExecutor(max_workers=1) as other:
        before = _bytes_read()
        other.submit(runner.run, program.parent, "--version").result(timeout=HANG_GUARD_SECONDS)
        assert _bytes_read() - before > 2 * program.stat().st_size
