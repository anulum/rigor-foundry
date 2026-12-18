# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — POSIX ignored inventory lifecycle
"""Verify public scanner refusal and recovery during changes to live Linux inputs."""

from __future__ import annotations

import itertools
import os
import resource
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import pytest
from repository_audit_git_repository import GitRepository
from syscall_stop import StopRule, run_inspected, run_stopped

from rigor_foundry import scan_repository
from rigor_foundry.ignored_inventory import IgnoredCapture, IgnoredInventoryEvidence

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="requires Linux descriptor I/O")


@dataclass(frozen=True)
class _Observation:
    """Own a Git repository and its single disposable ignored input."""

    repository: GitRepository
    path: Path
    head: str

    def scan(self) -> IgnoredInventoryEvidence:
        """Read the declared observation through the package's public entry point."""
        return scan_repository(self.repository.root).ignored_inventory_evidence[0]


def _observation(root: Path, capture: IgnoredCapture, *, directory: bool) -> _Observation:
    """Create a real tracked anchor and a declaration for an ignored input."""
    repository = GitRepository.create(root)
    relative = ".rigor/input/measurement"
    repository.write_text("src/pkg/value.py", "VALUE = 1\n")
    repository.write_policy(
        ignored_inventory=[{"evidence_id": "measurement", "path": relative, "capture": capture}]
    )
    head = repository.commit()
    path = root / relative
    if directory:
        path.mkdir(parents=True)
    else:
        repository.write_text(relative, "measured value\n")
    return _Observation(repository, path, head)


def _assert_recovered(observation: _Observation, healthy: IgnoredInventoryEvidence) -> None:
    """Verify the refusal released its handles and left Git state intact."""
    assert healthy.status == "observed"
    assert observation.scan() == healthy
    assert (
        observation.repository.git_command("rev-parse", "HEAD").stdout.strip() == observation.head
    )
    assert observation.repository.git_command("status", "--porcelain").stdout == ""


def _assert_refused(evidence: IgnoredInventoryEvidence, reason: str) -> None:
    """Require the actual refusal reason and absence of byte or digest evidence."""
    assert (evidence.status, evidence.reason) == ("unavailable", reason)
    assert evidence.byte_size is None and evidence.content_sha256 is None


# Scans the repository and reports its first ignored-inventory evidence in full.
_SCAN_EVIDENCE = """
import sys
from pathlib import Path

from rigor_foundry import scan_repository

evidence = scan_repository(Path(sys.argv[1])).ignored_inventory_evidence[0]
print(f"{evidence.status}|{evidence.reason}|{evidence.byte_size}|{evidence.content_sha256}")
"""


def _scan_held(observation: _Observation, rule: StopRule, change: Callable[[], None]) -> str:
    """Scan in a child held at ``rule``, make ``change``, and return the evidence line."""
    completed = run_stopped(
        [sys.executable, "-c", _SCAN_EVIDENCE, str(observation.repository.root)],
        rule,
        change,
    )
    assert completed.returncode == 0, completed.stderr
    return completed.stdout.splitlines()[-1]


@pytest.mark.parametrize("phase", ["before-open", "after-open", "metadata-change"])
def test_presence_refuses_changes_to_bound_input(tmp_path: Path, phase: str) -> None:
    """Exercise a disappearing directory or identity change during presence capture.

    The scan runs in a child under strace, held on leaving the first status check of
    the input's name (before it is opened) or the first fstat of its opened
    descriptor; the test then moves the real directory away or moves its
    modification time on by two seconds.
    """
    observation = _observation(tmp_path / "repository", "presence", directory=True)
    path = observation.path
    healthy = observation.scan()
    metadata = path.stat()
    displaced = tmp_path / "displaced"
    if phase == "after-open":
        rule = StopRule("fstat", path)
    else:
        rule = StopRule("newfstatat", Path(path.name))

    def change() -> None:
        if phase == "metadata-change":
            os.utime(path, ns=(metadata.st_atime_ns, metadata.st_mtime_ns + 2_000_000_000))
        else:
            path.rename(displaced)

    line = _scan_held(observation, rule, change)
    if phase == "metadata-change":
        os.utime(path, ns=(metadata.st_atime_ns, metadata.st_mtime_ns))
    else:
        displaced.rename(path)
    assert line == "unavailable|changed-while-read|None|None"
    _assert_recovered(observation, healthy)


@pytest.mark.parametrize(
    ("phase", "expectation"),
    [
        ("before-entry-stat", "changed-while-read"),
        ("before-child-open", "inaccessible"),
        ("after-child-read", "inaccessible"),
        ("before-content-read", "inaccessible"),
    ],
)
def test_directory_refuses_disappearing_descendant(
    tmp_path: Path, phase: str, expectation: str
) -> None:
    """Verify several disappearance boundaries using a real directory digest scan.

    The scan runs in a child under strace, held on leaving the call that ends each
    boundary, and the test then moves the real entry away: the end of the first
    listing, the status check of the nested directory or of the file, or the last
    fstat of the nested directory after its own read.
    """
    observation = _observation(tmp_path / "repository", "directory-sha256", directory=True)
    child = observation.path / "nested"
    target = observation.path / "reading.txt"
    if phase in {"before-child-open", "after-child-read"}:
        child.mkdir()
        target = child
    else:
        target.write_text("measured value\n", encoding="utf-8")
    healthy = observation.scan()
    rules = {
        "before-entry-stat": StopRule("getdents64", observation.path, occurrence=2),
        "before-child-open": StopRule("newfstatat", Path(child.name)),
        "after-child-read": StopRule("fstat", child, occurrence=5),
        "before-content-read": StopRule("newfstatat", Path(target.name)),
    }
    displaced = tmp_path / "displaced"

    def move() -> None:
        target.rename(displaced)

    line = _scan_held(observation, rules[phase], move)
    displaced.rename(target)
    assert line == f"unavailable|{expectation}|None|None"
    _assert_recovered(observation, healthy)


def _exhaust_descriptors(pid: int) -> int:
    """Lower the held process's soft descriptor limit to its lowest free number.

    Parameters
    ----------
    pid : int
        The held process.

    Returns
    -------
    int
        The new soft limit, the number its next descriptor would have taken.
    """
    held = {int(name) for name in os.listdir(f"/proc/{pid}/fd")}
    lowest = next(number for number in itertools.count() if number not in held)
    _, hard = resource.prlimit(pid, resource.RLIMIT_NOFILE)
    resource.prlimit(pid, resource.RLIMIT_NOFILE, (lowest, hard))
    return lowest


@pytest.mark.parametrize(
    ("call", "occurrence", "reason"),
    [("fstat", 2, "inaccessible"), ("close", 1, "changed-while-read")],
)
def test_directory_refuses_real_descriptor_exhaustion(
    tmp_path: Path, call: str, occurrence: int, reason: str
) -> None:
    """A listing whose descriptor duplicate meets a really exhausted table is refused.

    The scan runs in a child under strace, held on leaving the input directory's second
    fstat, just before the first listing duplicates the directory's descriptor, or on
    leaving the first listing's close, just before the second listing does. While it is
    held, its soft descriptor limit is lowered to the lowest number it has free, so the
    kernel itself refuses that duplicate with EMFILE.

    Parameters
    ----------
    tmp_path : Path
        Owned repository allocation.
    call : str
        The call the child is held on leaving.
    occurrence : int
        Which of that call's uses on the input directory holds the child.
    reason : str
        The refusal the listing must report.
    """
    observation = _observation(tmp_path / "repository", "directory-sha256", directory=True)
    healthy = observation.scan()
    completed, lowest = run_inspected(
        [sys.executable, "-c", _SCAN_EVIDENCE, str(observation.repository.root)],
        StopRule(call, observation.path, occurrence=occurrence),
        _exhaust_descriptors,
    )
    assert lowest > 2
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.splitlines()[-1] == f"unavailable|{reason}|None|None"
    _assert_recovered(observation, healthy)


def test_directory_refuses_metadata_change_after_listing(tmp_path: Path) -> None:
    """Change a directory timestamp after the complete real directory read.

    The scan runs in a child under strace, held on leaving the fifth fstat of the
    input directory, the snapshot at the end of its read and just before the final
    check of its name; the test moves the real modification time on by two seconds.
    """
    observation = _observation(tmp_path / "repository", "directory-sha256", directory=True)
    healthy = observation.scan()
    metadata = observation.path.stat()

    def change() -> None:
        os.utime(observation.path, ns=(metadata.st_atime_ns, metadata.st_mtime_ns + 2_000_000_000))

    line = _scan_held(observation, StopRule("fstat", observation.path, occurrence=5), change)
    os.utime(observation.path, ns=(metadata.st_atime_ns, metadata.st_mtime_ns))
    assert line == "unavailable|changed-while-read|None|None"
    _assert_recovered(observation, healthy)


# Scans the repository and reports its first evidence, or the scan's refusal.
_SCAN_OR_REFUSAL = """
import sys
from pathlib import Path

from rigor_foundry import scan_repository

try:
    evidence = scan_repository(Path(sys.argv[1])).ignored_inventory_evidence[0]
    print(f"{evidence.status}|{evidence.reason}|{evidence.byte_size}|{evidence.content_sha256}")
except RuntimeError as exc:
    print(f"refused|{exc}")
"""


def _scan_or_refusal_held(
    observation: _Observation, rule: StopRule, change: Callable[[], None]
) -> str:
    """Scan in a child held at ``rule``, make ``change``, and return its last line."""
    completed = run_stopped(
        [sys.executable, "-c", _SCAN_OR_REFUSAL, str(observation.repository.root)],
        rule,
        change,
    )
    assert completed.returncode == 0, completed.stderr
    return completed.stdout.splitlines()[-1]


@pytest.mark.parametrize("change", ["parent-move", "file-type"])
def test_file_refuses_parent_move_or_type_change(tmp_path: Path, change: str) -> None:
    """Check parent and regular-entry binding after real filesystem changes.

    The scan runs in a child under strace. For a parent move it is held on leaving
    the stable read's final status check of the file, and the real ``.rigor``
    directory moves away; for a type change it is held on leaving the first status
    check of the file, and the real file is replaced by a directory before it is
    read.
    """
    capture: IgnoredCapture = "file-sha256" if change == "parent-move" else "presence"
    observation = _observation(tmp_path / "repository", capture, directory=False)
    healthy = observation.scan()
    target = (
        observation.repository.root / ".rigor" if change == "parent-move" else observation.path
    )
    displaced = tmp_path / "displaced"
    name = Path(observation.path.name)

    def move() -> None:
        target.rename(displaced)
        if change == "file-type":
            target.mkdir()

    rule = StopRule("newfstatat", name, occurrence=3 if change == "parent-move" else 1)
    line = _scan_or_refusal_held(observation, rule, move)
    if change == "file-type":
        target.rmdir()
    displaced.rename(target)
    if change == "parent-move":
        assert line.startswith("refused|repository root changed during ignored inventory")
    else:
        assert line == "unavailable|changed-while-read|None|None"
    _assert_recovered(observation, healthy)


@pytest.mark.skipif(
    sys.platform != "linux" or os.geteuid() == 0, reason="requires unprivileged Linux"
)
def test_file_refuses_loss_of_parent_search_access(tmp_path: Path) -> None:
    """Make the owned directory unsearchable after its descriptor opens.

    The scan runs in a child under strace, held on leaving the collector's open of
    the input's parent directory (the second open of that name in the scan); the
    test then really revokes every permission on that directory.
    """
    observation = _observation(tmp_path / "repository", "file-sha256", directory=False)
    healthy = observation.scan()
    parent = observation.path.parent
    mode = parent.stat().st_mode

    def deny_search() -> None:
        parent.chmod(0)

    try:
        line = _scan_or_refusal_held(
            observation, StopRule("openat", Path(parent.name), occurrence=2), deny_search
        )
    finally:
        parent.chmod(mode)
    assert line == "unavailable|inaccessible|None|None"
    _assert_recovered(observation, healthy)


def test_displaced_repository_root_refuses_scan(tmp_path: Path) -> None:
    """Revalidate the original root pathname after an owned repository moves.

    The scan runs in a child under strace. Each no-follow open of the root walks its
    components from ``/``, and the fifth walk is the revalidation after collection;
    the child is held on leaving that walk's open of the root's parent component,
    and the test moves the real repository away.
    """
    observation = _observation(tmp_path / "repository", "file-sha256", directory=False)
    healthy = observation.scan()
    root = observation.repository.root
    displaced = tmp_path / "displaced"

    def move() -> None:
        root.rename(displaced)

    line = _scan_or_refusal_held(
        observation, StopRule("openat", Path(root.parent.name), occurrence=5), move
    )
    displaced.rename(root)
    assert line.startswith("refused|repository root changed during ignored inventory")
    _assert_recovered(observation, healthy)
