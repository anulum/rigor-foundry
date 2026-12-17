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
``SIGSTOP`` arrives at syscall exit), the test makes a real filesystem change
while the child is held, and ``SIGCONT`` lets the unchanged product code meet
it. Nothing in the child is replaced; only the moment is chosen.

CI's Linux test lanes install a pinned strace and set ``RIGOR_REQUIRE_STRACE=1``,
so a missing strace fails there. Elsewhere these tests are skipped.
"""

from __future__ import annotations

import contextlib
import os
import shutil
import signal
import subprocess  # nosec B404
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

import pytest

REQUIRE_ENVIRONMENT = "RIGOR_REQUIRE_STRACE"
# A tracee is in "tracing stop" for an instant at every traced call; the
# injected stop lasts until SIGCONT. These many consecutive reads, POLL apart,
# tell the two apart.
STABLE_READS = 5
POLL_SECONDS = 0.01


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


def descendants(pid: int) -> list[int]:
    """Return every live descendant of a process, depth first.

    Parameters
    ----------
    pid : int
        The ancestor.

    Returns
    -------
    list[int]
        The descendants' process ids.
    """
    found: list[int] = []
    pending = [pid]
    while pending:
        current = pending.pop()
        try:
            children = Path(f"/proc/{current}/task/{current}/children").read_text(encoding="utf-8")
        except OSError:
            continue
        for child in children.split():
            found.append(int(child))
            pending.append(int(child))
    return found


def await_stop(process: subprocess.Popen[str], deadline: float) -> int:
    """Return the held tracee once it has stayed in tracing stop.

    Parameters
    ----------
    process : subprocess.Popen[str]
        The running strace.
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
    streak: dict[int, int] = {}
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError("the child finished before it reached the chosen call")
        stopped = [pid for pid in descendants(process.pid) if tracing_state(pid) == "t"]
        streak = {pid: streak.get(pid, 0) + 1 for pid in stopped}
        for pid, reads in streak.items():
            if reads >= STABLE_READS:
                return pid
        time.sleep(POLL_SECONDS)
    raise TimeoutError("the child never stopped at the chosen call")


def run_stopped(
    command: Sequence[str],
    rule: StopRule,
    action: Callable[[], None],
    *,
    timeout: float = 60.0,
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
    strace = strace_executable(os.environ if environment is None else environment)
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
        held = await_stop(process, time.monotonic() + timeout)
        action()
        os.kill(held, signal.SIGCONT)
        stdout, stderr = process.communicate(timeout=timeout)
    except BaseException:
        # strace and every tracee share the new session's process group, which
        # is already gone when the child finished on its own.
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
        process.communicate()
        raise
    return subprocess.CompletedProcess(list(command), process.returncode, stdout, stderr)
