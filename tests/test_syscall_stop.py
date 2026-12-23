# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the syscall stop harness against real children
"""Show that the harness holds a real child exactly at its call, and fails closed otherwise."""

from __future__ import annotations

import errno
import os
import subprocess
import sys
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS
from syscall_stop import (
    REQUIRE_ENVIRONMENT,
    StopRule,
    path_status_call,
    run_inspected,
    run_stopped,
    run_with_error,
    run_with_result,
    strace_executable,
    tracing_state,
)

# Writes a file, syncs its directory once, then reports whether a marker that
# nothing in the child creates is present.
_SYNC_THEN_LOOK = """
import os
import sys
from pathlib import Path

directory = Path(sys.argv[1])
(directory / "data").write_text("x", encoding="utf-8")
descriptor = os.open(directory, os.O_RDONLY)
os.fsync(descriptor)
os.close(descriptor)
print("marker seen" if (directory / "marker").exists() else "marker missing")
"""


def test_a_held_child_meets_the_change_made_while_it_waits(tmp_path: Path) -> None:
    """The change made while the child is held at its directory sync is what it then sees.

    Run alone, the same child reports the marker missing; held at its first
    directory ``fsync``, it reports the marker the test created meanwhile.
    """
    alone = subprocess.run(
        [sys.executable, "-c", _SYNC_THEN_LOOK, str(tmp_path)],
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=True,
    )
    assert alone.stdout.splitlines()[-1] == "marker missing"
    (tmp_path / "data").unlink()

    def create_marker() -> None:
        assert (tmp_path / "data").exists()
        (tmp_path / "marker").write_text("", encoding="utf-8")

    held = run_stopped(
        [sys.executable, "-c", _SYNC_THEN_LOOK, str(tmp_path)],
        StopRule("fsync", tmp_path),
        create_marker,
    )
    assert held.returncode == 0, held.stderr
    assert held.stdout.splitlines()[-1] == "marker seen"


def test_a_child_that_never_reaches_the_call_is_reported(tmp_path: Path) -> None:
    """A rule for a second sync the child never makes fails instead of waiting."""

    def never_called() -> None:
        raise AssertionError("no stop should have happened")

    with pytest.raises(RuntimeError, match="finished before it reached the chosen call"):
        run_stopped(
            [sys.executable, "-c", _SYNC_THEN_LOOK, str(tmp_path)],
            StopRule("fsync", tmp_path, occurrence=2),
            never_called,
        )


def test_a_child_that_waits_without_the_call_times_out(tmp_path: Path) -> None:
    """A child that never makes the call fails at the deadline and is ended."""

    def never_called() -> None:
        raise AssertionError("no stop should have happened")

    with pytest.raises(TimeoutError, match="never stopped"):
        run_stopped(
            [sys.executable, "-c", "import time; time.sleep(60)"],
            StopRule("fsync", tmp_path),
            never_called,
            timeout=1.0,
        )


def test_strace_is_found_required_or_skipped(tmp_path: Path) -> None:
    """A real PATH without strace fails where strace is required and skips elsewhere."""
    assert Path(strace_executable()).name == "strace"
    empty = tmp_path / "empty-path"
    empty.mkdir()
    with pytest.raises(RuntimeError, match="required here"):
        strace_executable({"PATH": str(empty), REQUIRE_ENVIRONMENT: "1"})
    with pytest.raises(pytest.skip.Exception, match="not installed"):
        strace_executable({"PATH": str(empty)})


def test_a_finished_process_has_no_state_and_a_live_one_has_one() -> None:
    """A reaped child's id reads as gone; a live process reports its state letter."""
    reaped = subprocess.Popen([sys.executable, "-c", "pass"])
    reaped.wait(timeout=HANG_GUARD_SECONDS)
    assert tracing_state(reaped.pid) is None
    assert tracing_state(os.getpid()) == "R"


# Syncs a directory and reports success or the error number the sync returned.
_SYNC_AND_REPORT = """
import os
import sys

descriptor = os.open(sys.argv[1], os.O_RDONLY)
try:
    os.fsync(descriptor)
    print("synced")
except OSError as exc:
    print(f"OSError|{exc.errno}")
finally:
    os.close(descriptor)
"""


def test_a_chosen_call_fails_with_the_named_error(tmp_path: Path) -> None:
    """The chosen call returns the named error once; unchosen runs are untouched."""
    command = [sys.executable, "-c", _SYNC_AND_REPORT, str(tmp_path)]
    plain = subprocess.run(
        command, capture_output=True, text=True, timeout=HANG_GUARD_SECONDS, check=True
    )
    assert plain.stdout.splitlines()[-1] == "synced"
    failed = run_with_error(command, StopRule("fsync", tmp_path), "EIO")
    assert failed.returncode == 0, failed.stderr
    assert failed.stdout.splitlines()[-1] == f"OSError|{errno.EIO}"


def test_the_path_status_call_holds_a_child_at_its_lstat(tmp_path: Path) -> None:
    """The probed call is the one this interpreter makes for ``os.lstat``.

    The child checks a real file, is held on leaving that check, and looks
    again after the test removes the file; it sees the removal, so the hold
    fell between the two looks.
    """
    checked = tmp_path / "checked"
    checked.write_text("present", encoding="utf-8")
    completed = run_stopped(
        [
            sys.executable,
            "-c",
            "import os, sys; os.lstat(sys.argv[1]); print(os.path.lexists(sys.argv[1]))",
            str(checked),
        ],
        StopRule(path_status_call(), checked),
        checked.unlink,
    )
    assert path_status_call() in {"lstat", "newfstatat"}
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.splitlines()[-1] == "False"


def test_a_supplied_result_replaces_one_real_read(tmp_path: Path) -> None:
    """The chosen read returns the supplied result; the next one reads the file."""
    read = tmp_path / "read"
    read.write_bytes(b"content")
    completed = run_with_result(
        [
            sys.executable,
            "-c",
            "import os, sys; fd = os.open(sys.argv[1], os.O_RDONLY); "
            "print(len(os.pread(fd, 7, 0)), len(os.pread(fd, 7, 0)))",
            str(read),
        ],
        StopRule("pread64", read),
        0,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.splitlines()[-1] == "0 7"


def test_only_the_first_process_to_reach_the_call_is_held(tmp_path: Path) -> None:
    """A second process that reaches the same call continues without the test.

    Two real grandchildren each open the same file once; strace stops both on
    leaving that call, the first is held for the change and the second is
    released at once, so the run ends instead of reaching its timeout.
    """
    opened = tmp_path / "opened"
    opened.write_text("before", encoding="utf-8")
    reader = "import sys; print(open(sys.argv[1], encoding='utf-8').read())"

    def rewrite() -> None:
        opened.write_text("after", encoding="utf-8")

    completed = run_stopped(
        [
            sys.executable,
            "-c",
            "import subprocess, sys\n"
            "for _ in range(2):\n"
            "    subprocess.run([sys.executable, '-c', sys.argv[1], sys.argv[2]], check=True)\n",
            reader,
            str(opened),
        ],
        StopRule("openat", opened),
        rewrite,
        timeout=HANG_GUARD_SECONDS,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.splitlines() == ["after", "after"]


def test_the_held_process_can_be_read_while_it_waits(tmp_path: Path) -> None:
    """``run_inspected`` hands over the held process, whose real state is readable."""
    held_at = tmp_path / "synced"
    held_at.mkdir()
    completed, argument_vector = run_inspected(
        [
            sys.executable,
            "-c",
            "import os, sys; os.fsync(os.open(sys.argv[1], os.O_RDONLY))",
            str(held_at),
        ],
        StopRule("fsync", held_at),
        lambda pid: Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")[:-1],
    )
    assert completed.returncode == 0, completed.stderr
    assert argument_vector[-1] == os.fsencode(held_at)
