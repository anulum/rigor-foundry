# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the bounded start of the import sandbox, with real Bubblewrap
"""Verify that the import sandbox starts only once bounded, and refuses every other start."""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

from hang_guard import HANG_GUARD_SECONDS
from syscall_stop import run_inspected, strace_executable
from test_sarif_import_execution import SANDBOX_SETUP

from rigor_foundry.sarif_import_execution import FILE_SIZE_CAP

# Starts a real sandbox through the import run's start hook, optionally under a lower hard
# file-size limit, with a tool that only writes a marker file; prints the refusal reason,
# or "started", after printing its own process id first. After a refusal it waits a
# second, so a tool that was let go would have written its marker by the time the test
# looks.
RUN_BOUNDED = """
import os
import resource
import sys
import time
from rigor_foundry.adapter_runtime import stream_process
from rigor_foundry.sarif_import_channel import SecondOutputChannel
from rigor_foundry.sarif_import_document import SarifImportRefused
from rigor_foundry.sarif_import_execution import SecondOutputRun
from rigor_foundry.sarif_import_profile import import_profile_by_name
from rigor_foundry.sandbox_provenance import inspect_bubblewrap

print(os.getpid(), flush=True)
marker, hard_limit, timeout, *sandbox = sys.argv[1:]
if hard_limit:
    resource.setrlimit(resource.RLIMIT_FSIZE, (int(hard_limit), int(hard_limit)))
with SecondOutputChannel() as channel:
    run = SecondOutputRun(import_profile_by_name("semgrep-local-sarif-import-v1"), channel)
    launch, descriptors = run.wrap(
        (*sandbox, "--", "/bin/sh", "-c", f"echo ran > {marker}"), (), "0" * 64
    )
    try:
        stream_process(
            launch,
            sandbox=inspect_bubblewrap(),
            environment={"PATH": "/usr/bin:/bin"},
            timeout_seconds=int(timeout),
            pass_fds=descriptors,
            on_start=run.started,
        )
    except SarifImportRefused as refused:
        run.close()
        time.sleep(1)
        print(refused.reason)
    else:
        run.close()
        print("started")
"""


# Makes this process undumpable, so a child can no longer open its descriptor links, then
# tries to run the attested Bubblewrap; prints the exception's type.
RUN_UNDUMPABLE = """
import ctypes
from rigor_foundry.adapter_runtime import stream_process
from rigor_foundry.sandbox_provenance import inspect_bubblewrap

sandbox = inspect_bubblewrap()
if ctypes.CDLL(None, use_errno=True).prctl(4, 0, 0, 0, 0) != 0:
    raise OSError(ctypes.get_errno(), "PR_SET_DUMPABLE failed")
try:
    stream_process(
        ("--ro-bind", "/", "/", "--", "/bin/true"),
        sandbox=sandbox,
        environment={"PATH": "/usr/bin:/bin"},
        timeout_seconds=HANG_GUARD_SECONDS,
    )
except RuntimeError as refused:
    print(type(refused).__name__, type(refused.__cause__).__name__)
else:
    print("started")
""".replace("HANG_GUARD_SECONDS", str(HANG_GUARD_SECONDS))


def _await_end(pid: int) -> bool:
    """Wait at most 30 seconds for the held process to be gone; return whether it is."""
    deadline = time.monotonic() + HANG_GUARD_SECONDS
    while Path(f"/proc/{pid}").exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    return not Path(f"/proc/{pid}").exists()


def _sandbox(root: Path) -> tuple[str, ...]:
    """Return real Bubblewrap arguments whose tool can write only under ``root``."""
    return (
        "--die-with-parent",
        "--new-session",
        "--unshare-all",
        "--ro-bind",
        "/",
        "/",
        "--bind",
        str(root),
        str(root),
    )


def _run_bounded(marker: Path, hard_limit: str, timeout: int, *sandbox: str) -> str:
    """Run the bounded start in a child and return the line it printed last."""
    completed = subprocess.run(
        [sys.executable, "-c", RUN_BOUNDED, str(marker), hard_limit, str(timeout), *sandbox],
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    return completed.stdout.splitlines()[-1]


def test_the_cap_is_set_before_the_sandbox_is_let_go(tmp_path: Path) -> None:
    """The start hook sets the child's cap before it writes Bubblewrap's block descriptor.

    The bounded start runs under strace, which records the real calls of the program
    and its children. Among the program's own calls, the file-size limit on the sandbox
    child precedes the one-byte write that lets Bubblewrap go on.

    Parameters
    ----------
    tmp_path : Path
        Owned trace and marker allocations.
    """
    trace = tmp_path / "trace"
    marker = tmp_path / "marker"
    completed = subprocess.run(
        [
            strace_executable(),
            "-f",
            "-qq",
            "-o",
            str(trace),
            "-e",
            "signal=none",
            "-e",
            "trace=prlimit64,write",
            sys.executable,
            "-c",
            RUN_BOUNDED,
            str(marker),
            "",
            "30",
            *_sandbox(tmp_path),
        ],
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.splitlines()[-1] == "started"
    lines = trace.read_text(encoding="utf-8").splitlines()
    # The program prints its own process id first, so its calls are found by that id
    # rather than by the trace's first line. strace pads the id column to a fixed width,
    # so the id and the call are split on any run of spaces.
    program = completed.stdout.splitlines()[0]
    own = [fields[1] for fields in (line.split(None, 1) for line in lines) if fields[0] == program]
    caps = [
        index
        for index, call in enumerate(own)
        if call.startswith("prlimit64(") and "RLIMIT_FSIZE" in call
    ]
    releases = [
        index
        for index, call in enumerate(own)
        if call.startswith("write(") and ', "\\n", 1' in call
    ]
    assert len(caps) == 1 and len(releases) == 1, "\n".join([program, *lines[:60]])
    assert f"rlim_cur={FILE_SIZE_CAP}, rlim_max={FILE_SIZE_CAP}" in own[caps[0]]
    assert caps[0] < releases[0]


def test_a_refused_descriptor_link_is_a_typed_refusal() -> None:
    """A process whose descriptor links its child may not open cannot start Bubblewrap.

    An undumpable process's /proc entries refuse other processes of the same user, its
    own children included, so the child's exec through the parent's link fails for real.
    The refusal is typed, and nothing falls back to another path.
    """
    completed = subprocess.run(
        [sys.executable, "-c", RUN_UNDUMPABLE],
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.splitlines()[-1] == "SandboxLaunchRefused PermissionError"


def test_a_sandbox_that_fails_before_reporting_its_child_is_refused(tmp_path: Path) -> None:
    """Bubblewrap refusing its options reports no child, so nothing is bounded or run.

    Parameters
    ----------
    tmp_path : Path
        Owned marker allocation.
    """
    marker = tmp_path / "marker"
    assert _run_bounded(marker, "", 30, "--no-such-option") == "bound-unconfirmed"
    assert not marker.exists()


def test_a_child_that_cannot_take_the_bound_is_ended_before_its_tool_runs(
    tmp_path: Path,
) -> None:
    """A hard limit below the cap cannot be raised, so the sandbox ends before the tool.

    An unprivileged process cannot raise a hard limit, and the sandbox child inherits the
    lower one from its caller, so setting the cap on it fails for real. The same sandbox
    with the inherited limits runs its tool, which writes the marker.

    Parameters
    ----------
    tmp_path : Path
        Owned marker allocations.
    """
    started = tmp_path / "started"
    assert _run_bounded(started, "", 30, *_sandbox(tmp_path)) == "started"
    assert started.read_text(encoding="utf-8") == "ran\n"
    marker = tmp_path / "marker"
    lowered = str(FILE_SIZE_CAP - 1)
    assert _run_bounded(marker, lowered, 30, *_sandbox(tmp_path)) == "bound-unconfirmed"
    assert not marker.exists()


def test_a_sandbox_that_does_not_report_its_child_by_the_deadline_is_ended(
    tmp_path: Path,
) -> None:
    """A sandbox held before it reports its child is ended at the run's deadline.

    Bubblewrap is held under strace when it opens /proc, before it creates the child, and
    stays held until the run with a two-second deadline has ended it.

    Parameters
    ----------
    tmp_path : Path
        Owned marker allocation.
    """
    marker = tmp_path / "marker"
    completed, ended = run_inspected(
        [sys.executable, "-c", RUN_BOUNDED, str(marker), "", "2", *_sandbox(tmp_path)],
        SANDBOX_SETUP,
        _await_end,
        timeout=HANG_GUARD_SECONDS,
    )
    assert ended
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.splitlines()[-1] == "bound-unconfirmed"
    assert not marker.exists()
