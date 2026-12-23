# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — stop a real child at an exact system call, act, and continue
"""Hold a real child at one system call so a test can make a real change there.

A guard against a concurrent change can only be tested at the instant it
checks. strace stops the child on leaving the chosen call (its injected
``SIGSTOP`` arrives at syscall exit) and reports the stop in its own output;
the test then makes a real filesystem change while the child is held, and
``SIGCONT`` lets the unchanged product code meet it. Nothing in the child is
replaced; only the moment is chosen.

CI's Linux test lanes install a pinned strace and set ``RIGOR_REQUIRE_STRACE=1``,
so a missing strace fails there. Elsewhere these tests are skipped.
"""

from __future__ import annotations

import contextlib
import functools
import os
import shutil
import signal
import subprocess  # nosec B404
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TypeVar

import pytest
from hang_guard import HANG_GUARD_SECONDS

REQUIRE_ENVIRONMENT = "RIGOR_REQUIRE_STRACE"
# strace's report of the injected group-stop. A tracee also passes through
# "tracing stop" at every system call strace inspects, so the process state
# alone cannot tell the held child from a busy one; this line can.
HELD_MARKER = "--- stopped by SIGSTOP ---"
POLL_SECONDS = 0.01
Observed = TypeVar("Observed")


@dataclass(frozen=True)
class StopRule:
    """Stop on leaving the n-th matching call of one syscall on one path."""

    syscall: str
    path: Path
    occurrence: int = 1


def strace_executable(environment: Mapping[str, str] = os.environ) -> str:
    """Return strace's path, or skip where it is missing and not required.

    Parameters
    ----------
    environment : Mapping[str, str]
        The environment whose ``PATH`` and requirement flag decide.

    Returns
    -------
    str
        The strace executable.

    Raises
    ------
    RuntimeError
        strace is missing where ``RIGOR_REQUIRE_STRACE=1`` requires it.
    """
    found = shutil.which("strace", path=environment.get("PATH"))
    if found is not None:
        return found
    if environment.get(REQUIRE_ENVIRONMENT) == "1":
        raise RuntimeError("strace is required here but is not installed")
    pytest.skip("strace is not installed; CI's Linux lanes require it")


@functools.cache
def path_status_call() -> str:
    """Return the system call this interpreter makes for ``os.lstat`` of a path.

    Interpreters linked against a current C library make ``newfstatat`` for
    both ``os.lstat`` and ``os.stat``, as CI's do; standalone builds make
    ``lstat`` and ``stat``. A real probe of ``sys.executable`` under strace
    names the one in use, so a rule on a path's status check holds the child
    wherever it runs. Where the call is ``newfstatat``, a rule's occurrence
    counts the path's ``os.stat`` calls too.

    Returns
    -------
    str
        The name of the probed call, ``lstat`` or ``newfstatat`` on x86-64.
    """
    with tempfile.TemporaryDirectory(prefix="rigor-strace-probe-") as directory:
        probed = Path(directory, "probed")
        probed.touch()
        record = Path(directory, "trace")
        subprocess.run(  # nosec B603
            [
                strace_executable(),
                "-qq",
                "-o",
                str(record),
                "-P",
                str(probed),
                sys.executable,
                "-I",
                "-c",
                "import os, sys; os.lstat(sys.argv[1])",
                str(probed),
            ],
            check=True,
            capture_output=True,
            timeout=HANG_GUARD_SECONDS,
        )
        return record.read_text(encoding="utf-8").split("(", 1)[0].strip()


def tracing_state(pid: int) -> str | None:
    """Return the one-letter scheduler state of a live process, or None.

    Parameters
    ----------
    pid : int
        The process.

    Returns
    -------
    str | None
        The state letter from ``/proc/<pid>/status``, or None once it is gone.
    """
    try:
        status = Path(f"/proc/{pid}/status").read_text(encoding="utf-8")
    except OSError:
        return None
    # Every live process's status file has exactly one "State:" line.
    return status.split("\nState:", 1)[1].split()[0]


def await_stop(process: subprocess.Popen[str], report: Path, deadline: float) -> int:
    """Return the held tracee once strace reports its injected stop.

    Parameters
    ----------
    process : subprocess.Popen[str]
        The running strace.
    report : Path
        strace's output file, whose lines start with the tracee's process id.
    deadline : float
        The ``time.monotonic()`` instant after which waiting fails.

    Returns
    -------
    int
        The held tracee's process id.

    Raises
    ------
    RuntimeError
        The child finished without stopping.
    TimeoutError
        No stop came before the deadline.
    """
    while time.monotonic() < deadline:
        for line in report.read_text(encoding="utf-8").splitlines():
            if line.endswith(HELD_MARKER):
                return int(line.split()[0])
        if process.poll() is not None:
            raise RuntimeError("the child finished before it reached the chosen call")
        time.sleep(POLL_SECONDS)
    raise TimeoutError("the child never stopped at the chosen call")


def release_later_stops(report: Path, finished: threading.Event) -> None:
    """Continue every injected stop after the first until the run is finished.

    strace counts a rule's calls in each process separately, so every process
    that reaches the chosen call is stopped; only the first is held for the
    test's change, and each later one continues as soon as strace reports it.

    Parameters
    ----------
    report : Path
        strace's output file.
    finished : threading.Event
        Set once the traced command has ended.
    """
    released = 1
    while not finished.wait(POLL_SECONDS):
        stops = [
            line
            for line in report.read_text(encoding="utf-8").splitlines()
            if line.endswith(HELD_MARKER)
        ]
        for line in stops[released:]:
            with contextlib.suppress(ProcessLookupError):
                os.kill(int(line.split()[0]), signal.SIGCONT)
        released = max(released, len(stops))


def run_stopped(
    command: Sequence[str],
    rule: StopRule,
    action: Callable[[], None],
    *,
    timeout: float = HANG_GUARD_SECONDS,
    environment: Mapping[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run a command under strace, act while it is held, and let it finish.

    Parameters
    ----------
    command : Sequence[str]
        The real child command.
    rule : StopRule
        Where the child is held.
    action : Callable[[], None]
        The real change the test makes while the child is held.
    timeout : float
        Seconds for the stop and, separately, for the rest of the run.
    environment : Mapping[str, str] | None
        The child's environment; the test process's when None.

    Returns
    -------
    subprocess.CompletedProcess[str]
        The child's exit status and output.
    """
    completed, _ = run_inspected(
        command,
        rule,
        lambda _held: action(),
        timeout=timeout,
        environment=environment,
    )
    return completed


def run_inspected(
    command: Sequence[str],
    rule: StopRule,
    inspect: Callable[[int], Observed],
    *,
    timeout: float = HANG_GUARD_SECONDS,
    environment: Mapping[str, str] | None = None,
) -> tuple[subprocess.CompletedProcess[str], Observed]:
    """Run a command under strace, read or change things while it is held, and let it finish.

    ``inspect`` receives the held process's id, so it can read that process's
    real state under ``/proc/<pid>`` (its argument vector, open descriptors or
    resource limits) as well as change the filesystem.

    Parameters
    ----------
    command : Sequence[str]
        The real child command.
    rule : StopRule
        Where the child is held.
    inspect : Callable[[int], Observed]
        Called once with the held process's id while it is held.
    timeout : float
        Seconds for the stop and, separately, for the rest of the run.
    environment : Mapping[str, str] | None
        The child's environment; the test process's when None.

    Returns
    -------
    tuple[subprocess.CompletedProcess[str], Observed]
        The child's exit status and output, and what ``inspect`` returned.
    """
    observed: list[Observed] = []
    strace = strace_executable(os.environ if environment is None else environment)
    with tempfile.TemporaryDirectory() as private:
        report = Path(private) / "strace.out"
        report.touch(mode=0o600)
        completed = _run_reported(
            strace,
            report,
            command,
            rule,
            lambda held: observed.append(inspect(held)),
            timeout,
            environment,
        )
    return completed, observed[0]


def _run_reported(
    strace: str,
    report: Path,
    command: Sequence[str],
    rule: StopRule,
    action: Callable[[int], None],
    timeout: float,
    environment: Mapping[str, str] | None,
) -> subprocess.CompletedProcess[str]:
    argv = [
        strace,
        "-f",
        "-qq",
        "-o",
        str(report),
        "-e",
        "signal=SIGSTOP",
        "-e",
        f"trace={rule.syscall}",
        "-P",
        str(rule.path),
        "-e",
        f"inject={rule.syscall}:signal=SIGSTOP:when={rule.occurrence}",
        *command,
    ]
    process = subprocess.Popen(  # nosec B603
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=None if environment is None else dict(environment),
        start_new_session=True,
    )
    try:
        held = await_stop(process, report, time.monotonic() + timeout)
        assert tracing_state(held) == "t", "the reported child is not held"
        action(held)
        # The command itself may have ended the held process while it was held.
        with contextlib.suppress(ProcessLookupError):
            os.kill(held, signal.SIGCONT)
        finished = threading.Event()
        releaser = threading.Thread(target=release_later_stops, args=(report, finished))
        releaser.start()
        try:
            stdout, stderr = process.communicate(timeout=timeout)
        finally:
            finished.set()
            releaser.join()
    except BaseException:
        # strace and every tracee share the new session's process group, which
        # is already gone when the child finished on its own.
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
        process.communicate()
        raise
    return subprocess.CompletedProcess(list(command), process.returncode, stdout, stderr)


def run_with_error(
    command: Sequence[str],
    rule: StopRule,
    error: str,
    *,
    timeout: float = HANG_GUARD_SECONDS,
) -> subprocess.CompletedProcess[str]:
    """Run a command under strace with the chosen call failing once in the kernel's place.

    strace skips the ``rule.occurrence``-th matching call and returns ``error``
    from it, as the kernel would for a real fault; every other call runs.

    Parameters
    ----------
    command : Sequence[str]
        The real child command.
    rule : StopRule
        The call that fails.
    error : str
        The errno name the call returns, such as ``EBADF``.
    timeout : float
        Seconds for the run.

    Returns
    -------
    subprocess.CompletedProcess[str]
        The child's exit status and output.
    """
    return _run_injected(command, rule, f"error={error}", timeout=timeout)


def run_with_result(
    command: Sequence[str],
    rule: StopRule,
    result: int,
    *,
    timeout: float = HANG_GUARD_SECONDS,
) -> subprocess.CompletedProcess[str]:
    """Run a command under strace with the chosen call returning ``result`` once.

    strace skips the ``rule.occurrence``-th matching call and returns
    ``result`` in the kernel's place, such as a read that ends early; every
    other call runs.

    Parameters
    ----------
    command : Sequence[str]
        The real child command.
    rule : StopRule
        The call whose result strace supplies.
    result : int
        The return value, such as 0 bytes read.
    timeout : float
        Seconds for the run.

    Returns
    -------
    subprocess.CompletedProcess[str]
        The child's exit status and output.
    """
    return _run_injected(command, rule, f"retval={result}", timeout=timeout)


def _run_injected(
    command: Sequence[str],
    rule: StopRule,
    action: str,
    *,
    timeout: float,
) -> subprocess.CompletedProcess[str]:
    """Run a command under strace with one injection on the chosen call.

    Parameters
    ----------
    command : Sequence[str]
        The real child command.
    rule : StopRule
        The call strace replaces once.
    action : str
        strace's injection, ``error=<ERRNO>`` or ``retval=<N>``.
    timeout : float
        Seconds for the run.

    Returns
    -------
    subprocess.CompletedProcess[str]
        The child's exit status and output.
    """
    strace = strace_executable()
    argv = [
        strace,
        "-f",
        "-qq",
        "-o",
        os.devnull,
        "-e",
        f"trace={rule.syscall}",
        "-P",
        str(rule.path),
        "-e",
        f"inject={rule.syscall}:{action}:when={rule.occurrence}",
        *command,
    ]
    return subprocess.run(  # nosec B603
        argv, capture_output=True, text=True, timeout=timeout, check=False
    )
