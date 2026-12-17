# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — internal storage race tests
"""Force real filesystem changes between internal storage's paired observations.

Each test wraps the module function that makes one observation so that it first
changes the real file, directory or descriptor and then calls the genuine function.
No product seam is added and no observation result is fabricated.
"""

from __future__ import annotations

import errno
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from syscall_stop import StopRule, run_stopped, run_with_error

from rigor_foundry.internal_storage import (
    regular_file_identity,
)

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX storage races")


def _git(repository: Path, *arguments: str) -> None:
    subprocess.run(
        ["git", "-c", f"safe.directory={repository}", *arguments],
        cwd=repository,
        check=True,
        capture_output=True,
        text=True,
    )


def _repository(tmp_path: Path) -> Path:
    root = tmp_path / "repository"
    root.mkdir()
    _git(root, "init", "--quiet")
    (root / ".gitignore").write_text(".rigor-internal/\n", encoding="utf-8")
    _git(root, "add", ".gitignore")
    return root


def _record(path: Path, text: str = "first\n") -> tuple[int, int]:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return regular_file_identity(path, label="record")


def _replace(path: Path) -> None:
    replacement = path.with_name(path.name + ".replacement")
    replacement.write_text("replacement\n", encoding="utf-8")
    os.replace(replacement, path)


# Resolves the record path with Git trusted only from the given tool directory,
# and reports the refusal and the kind of its cause.
_RESOLVE_WITH_TRUSTED_GIT = """
import sys
from pathlib import Path

from rigor_foundry.git_provenance import GitTrustPolicy
from rigor_foundry.internal_storage import resolve_ignored_path

try:
    resolve_ignored_path(
        Path(sys.argv[1]),
        Path(".rigor-internal/record.json"),
        label="record",
        git_trust_policy=GitTrustPolicy(trusted_roots=(sys.argv[2],)),
    )
    print("resolved")
except RuntimeError as exc:
    print(f"{exc}|{type(exc.__cause__).__name__}")
"""


def test_tracked_check_reports_a_trusted_git_that_vanishes_before_use(tmp_path: Path) -> None:
    """A trusted Git removed before the tracked-path check fails closed with context.

    The resolution runs in a child under strace. Before each Git call the
    runner hashes the trusted executable through an open descriptor, in two
    reads. The child is held on leaving the first read of the fourth hash,
    the one the ``ls-files`` call makes, and the test removes the real
    executable; the runner then finds it gone, inside the tracked-path check.

    Parameters
    ----------
    tmp_path : Path
        Owned repository and trusted tool directory.
    """
    root = _repository(tmp_path)
    tools = tmp_path / "tools"
    tools.mkdir()
    real_git = shutil.which("git")
    assert real_git is not None
    executable = tools / "git"
    executable.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "--version" ]; then\n'
        "  printf '%s\\n' 'git version 2.43.0'\n"
        "  exit 0\n"
        "fi\n"
        f"exec '{Path(real_git).resolve(strict=True)}' \"$@\"\n",
        encoding="utf-8",
    )
    executable.chmod(0o755)

    completed = run_stopped(
        [sys.executable, "-c", _RESOLVE_WITH_TRUSTED_GIT, str(root), str(tools)],
        StopRule("read", executable, occurrence=7),
        executable.unlink,
    )
    assert completed.returncode == 0, completed.stderr
    refusal, cause = completed.stdout.splitlines()[-1].split("|")
    assert "git tracked-path check failed" in refusal
    assert cause in {"OSError", "FileNotFoundError", "RuntimeError"}
    assert not executable.exists()


# Resolves one record path under the repository's ignored records directory and
# reports the refusal and the kind of its cause.
_RESOLVE_RECORD = """
import sys
from pathlib import Path

from rigor_foundry.internal_storage import resolve_ignored_path

try:
    resolve_ignored_path(Path(sys.argv[1]), Path(".rigor-internal/records/one.json"), label="record")
    print("resolved")
except ValueError as exc:
    print(f"{exc}|{type(exc.__cause__).__name__}")
"""


def test_component_linked_out_after_the_ignore_check_cannot_escape(tmp_path: Path) -> None:
    """A directory swapped for an outside link after the checks is refused on resolution.

    The resolution runs in a child under strace. Git's ignore check runs in
    its own process, which examines the records directory by the path
    relative to the repository; that process is held on leaving the
    examination, and the test replaces the real directory with a link to a
    directory outside the repository. Git answers from what it examined, and
    the resolution's own final examination finds the link.

    Parameters
    ----------
    tmp_path : Path
        Owned repository and outside target.
    """
    root = _repository(tmp_path)
    records = root / ".rigor-internal/records"
    records.mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()

    def link_out() -> None:
        records.rmdir()
        records.symlink_to(outside, target_is_directory=True)

    completed = run_stopped(
        [sys.executable, "-c", _RESOLVE_RECORD, str(root)],
        StopRule("newfstatat", Path(".rigor-internal/records")),
        link_out,
    )
    assert completed.returncode == 0, completed.stderr
    refusal, cause = completed.stdout.splitlines()[-1].split("|")
    assert "path escapes the repository" in refusal
    assert cause == "ValueError"
    assert records.is_symlink()
    assert list(outside.iterdir()) == []


# Opens one record for verified append with the identity the parent recorded,
# and reports the refusal.
_OPEN_FOR_APPEND = """
import sys
from pathlib import Path

from rigor_foundry.internal_storage import open_verified_text_for_append

expected = (int(sys.argv[2]), int(sys.argv[3]))
try:
    with open_verified_text_for_append(Path(sys.argv[1]), expected, label="record"):
        pass
    print("opened")
except ValueError as exc:
    print(exc)
"""


def test_append_refuses_a_file_replaced_after_its_descriptor_opened(tmp_path: Path) -> None:
    """The path identity checked after opening must still be the opened inode.

    The append runs in a child under strace, held on leaving its first
    ``fstat`` of the descriptor it opened; the test replaces the real file at
    the path, so the path's identity no longer names the opened inode.

    Parameters
    ----------
    tmp_path : Path
        Owned record allocation.
    """
    path = tmp_path / "record.log"
    first, second = _record(path)
    completed = run_stopped(
        [sys.executable, "-c", _OPEN_FOR_APPEND, str(path), str(first), str(second)],
        StopRule("fstat", path),
        lambda: _replace(path),
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.splitlines()[-1] == "record changed while it was opened"
    assert path.read_text(encoding="utf-8") == "replacement\n"


def test_append_refuses_a_link_added_before_locking(tmp_path: Path) -> None:
    """A second hard link created around the lock is detected after locking.

    The append runs in a child under strace, held on leaving the ``flock`` of
    its descriptor; the test creates a real second link to the record, and the
    count read after locking finds two.

    Parameters
    ----------
    tmp_path : Path
        Owned record allocation.
    """
    path = tmp_path / "record.log"
    first, second_part = _record(path)
    second = tmp_path / "second-link.log"
    completed = run_stopped(
        [sys.executable, "-c", _OPEN_FOR_APPEND, str(path), str(first), str(second_part)],
        StopRule("flock", path),
        lambda: os.link(path, second),
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.splitlines()[-1] == "record gained another link before append locking"
    assert os.stat(path).st_nlink == 2
    assert second.read_text(encoding="utf-8") == "first\n"


def test_append_refuses_a_file_replaced_while_it_was_being_locked(tmp_path: Path) -> None:
    """The identity read after locking must still name the locked inode.

    The append runs in a child under strace, held on leaving the second
    ``fstat`` of its descriptor, the link count check made after locking; the
    test replaces the real file at the path, so the identity read that
    follows names another inode.

    Parameters
    ----------
    tmp_path : Path
        Owned record allocation.
    """
    path = tmp_path / "record.log"
    first, second = _record(path)
    completed = run_stopped(
        [sys.executable, "-c", _OPEN_FOR_APPEND, str(path), str(first), str(second)],
        StopRule("fstat", path, occurrence=2),
        lambda: _replace(path),
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.splitlines()[-1] == "record changed while append locking"


# Takes the exclusive lock on one path and reports the refusal, or that the body ran.
_TAKE_THE_LOCK = """
import sys
from pathlib import Path

from rigor_foundry.internal_storage import exclusive_lock

try:
    with exclusive_lock(Path(sys.argv[1])):
        print("the lock body ran")
except ValueError as exc:
    print(exc)
except OSError as exc:
    print(f"OSError|{exc.errno}")
"""


def test_lock_refuses_a_lock_file_replaced_before_entry(tmp_path: Path) -> None:
    """A lock file replaced while its lock is being taken is refused before the body runs.

    The lock is taken in a child under strace, held on leaving the ``flock``
    of the opened lock file; the test replaces the real file at the path, so
    the identity check before entry names another inode.

    Parameters
    ----------
    tmp_path : Path
        Owned lock allocation.
    """
    path = tmp_path / "record.lock"
    completed = run_stopped(
        [sys.executable, "-c", _TAKE_THE_LOCK, str(path)],
        StopRule("flock", path),
        lambda: _replace(path),
    )
    assert completed.returncode == 0, completed.stderr
    assert "lock path changed before entry" in completed.stdout.splitlines()[-1]
    assert path.read_text(encoding="utf-8") == "replacement\n"


@pytest.mark.parametrize("locked", ["parent directory", "lock file"])
def test_lock_propagates_a_real_unexpected_lock_failure(tmp_path: Path, locked: str) -> None:
    """A lock failure other than contention is re-raised unchanged, whichever lock fails.

    The lock is taken in a child under strace, whose ``flock`` of the chosen
    descriptor (the parent directory's, taken first, or the lock file's)
    returns ``EBADF`` in the kernel's place. The error reaches the caller with
    its own number, the body never runs, and only the locks actually taken are
    released.

    Parameters
    ----------
    tmp_path : Path
        Owned lock allocation.
    locked : str
        Which lock fails.
    """
    path = tmp_path / "record.lock"
    target = tmp_path if locked == "parent directory" else path
    completed = run_with_error(
        [sys.executable, "-c", _TAKE_THE_LOCK, str(path)], StopRule("flock", target), "EBADF"
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.splitlines() == [f"OSError|{errno.EBADF}"]
