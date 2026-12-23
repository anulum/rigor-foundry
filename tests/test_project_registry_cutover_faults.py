# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — project registry cutover fault-injection tests
"""Exercise durable evidence and rollback faults through the public cutover API."""

from __future__ import annotations

import errno
import json
import os
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS
from syscall_stop import StopRule, run_stopped
from test_project_registry_cutover import REGISTRY_PATH, filesystem, plan
from test_project_registry_models import authority, registry

from rigor_foundry.project_registry_cutover import (
    ProjectRegistryCutoverInvalid,
    apply_project_registry_cutover,
)
from rigor_foundry.project_registry_models import ProjectRegistration, ProjectRegistry

# Runs one cutover, the first or its successor, and reports how it ended: the
# refusal and its cause on two lines. The parent holds it under strace.
_REPORTED_CUTOVER = """
import sys
from pathlib import Path

sys.path.insert(0, sys.argv[3])
from test_project_registry_cutover import REGISTRY_PATH, plan
from test_project_registry_models import registry
from test_project_registry_recovery import successor

from rigor_foundry.project_registry_cutover import (
    ProjectRegistryCutoverInvalid,
    apply_project_registry_cutover,
)

first = registry()
if sys.argv[4] == "successor":
    outputs = tuple(update.output for update in plan(first).updates)
    cutover = plan(successor(first), previous_outputs=outputs)
else:
    cutover = plan(first)
try:
    apply_project_registry_cutover(Path(sys.argv[1]), REGISTRY_PATH, Path(sys.argv[2]), cutover)
    print("applied")
except ProjectRegistryCutoverInvalid as exc:
    print(exc)
    print(exc.__cause__)
"""


def held_cutover(
    root: Path,
    transactions: Path,
    rule: StopRule,
    change: Callable[[], None],
    which: str = "first",
) -> tuple[str, str]:
    """Run the real cutover held at ``rule``, make ``change``, and return its refusal and cause.

    Parameters
    ----------
    root : Path
        The monorepo root.
    transactions : Path
        The private transaction root.
    rule : StopRule
        Where the child is held.
    change : Callable[[], None]
        The real change made while it is held.
    which : str
        ``first`` for the initial cutover, ``successor`` for the next one.

    Returns
    -------
    tuple[str, str]
        The refusal's message and its cause's message.
    """
    completed = run_stopped(
        [
            sys.executable,
            "-c",
            _REPORTED_CUTOVER,
            str(root),
            str(transactions),
            str(Path(__file__).parent),
            which,
        ],
        rule,
        change,
    )
    assert completed.returncode == 0, completed.stderr
    refusal, cause = completed.stdout.splitlines()[-2:]
    return refusal, cause


@pytest.mark.parametrize(
    ("scenario", "match"),
    [
        ("journal-absent", "transaction journal is absent"),
        ("journal-digest", "transaction journal digest does not close"),
        ("journal-shape", "transaction journal is malformed"),
        ("journal-state-write", "transaction journal state cannot be updated"),
    ],
)
def test_cutover_rejects_a_journal_changed_before_its_state_update(
    tmp_path: Path, scenario: str, match: str
) -> None:
    """A journal removed, rewritten or made unwritable before its state update stops the cutover.

    The real cutover runs in a child held under strace on leaving the
    transaction directory's first ``fsync``, which follows the journal's
    write and precedes its state update. While it is held, the test checks
    that the journal is the prepared one and changes it for real; the
    unchanged cutover then meets the change.
    """
    candidate = registry()
    root, transactions = filesystem(tmp_path, candidate)
    directory = transactions / f"{candidate.generation_id}_{candidate.registry_sha256}"
    journal = directory / "journal.json"

    def change_the_journal() -> None:
        prepared = json.loads(journal.read_text(encoding="utf-8"))
        assert prepared["state"] == "prepared"
        if scenario == "journal-absent":
            journal.unlink()
        elif scenario == "journal-digest":
            journal.write_text(
                json.dumps({**prepared, "journal_sha256": "0" * 64}, sort_keys=True),
                encoding="utf-8",
            )
        elif scenario == "journal-shape":
            journal.write_text("[]", encoding="utf-8")
        else:
            directory.chmod(0o500)

    try:
        refusal, _ = held_cutover(
            root, transactions, StopRule("fsync", directory), change_the_journal
        )
    finally:
        if directory.exists():
            directory.chmod(0o700)
    assert refusal == match
    assert not (root / REGISTRY_PATH).exists()


# Runs one cutover with the kernel's file-size limit below the first snapshot.
# SIGXFSZ is ignored so that the write returns EFBIG instead of ending the
# process, and the limit is lifted again before the child reports and exits.
_UNDER_FILE_SIZE_LIMIT = """
import resource
import signal
import sys
from pathlib import Path

sys.path.insert(0, sys.argv[3])
from test_project_registry_cutover import REGISTRY_PATH, plan
from test_project_registry_models import registry

from rigor_foundry.project_registry_cutover import (
    ProjectRegistryCutoverInvalid,
    apply_project_registry_cutover,
)

signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
resource.setrlimit(resource.RLIMIT_FSIZE, (int(sys.argv[4]), hard))
try:
    apply_project_registry_cutover(
        Path(sys.argv[1]), REGISTRY_PATH, Path(sys.argv[2]), plan(registry())
    )
    outcome = "applied"
except ProjectRegistryCutoverInvalid as exc:
    cause = exc.__cause__
    outcome = f"{exc}|{getattr(cause, 'errno', None)}"
finally:
    resource.setrlimit(resource.RLIMIT_FSIZE, (soft, hard))
print(outcome)
"""


def test_cutover_reports_a_real_snapshot_write_failure(tmp_path: Path) -> None:
    """A snapshot the kernel refuses to write stops the cutover before any target changes.

    The cutover runs in a child whose file-size limit (100 bytes) is below the
    candidate registry snapshot, so the real write fails with ``EFBIG``.
    """
    candidate = registry()
    root, transactions = filesystem(tmp_path, candidate)
    cutover = plan(candidate)
    completed = subprocess.run(
        [
            sys.executable,
            "-c",
            _UNDER_FILE_SIZE_LIMIT,
            str(root),
            str(transactions),
            str(Path(__file__).parent),
            "100",
        ],
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    outcome = completed.stdout.splitlines()[-1]
    assert outcome == f"transaction snapshot could not be created|{errno.EFBIG}"
    assert not (root / REGISTRY_PATH).exists()
    assert not any((root / update.output.target_path).exists() for update in cutover.updates)


def test_cutover_restores_prior_state_when_a_consumer_directory_refuses_the_write(
    tmp_path: Path,
) -> None:
    """A consumer whose directory is read-only fails the cutover and undoes the earlier writes.

    The first consumer is written for real, the second consumer's directory
    really refuses the replacement, and the real rollback removes the first.
    """
    candidate = registry()
    root, transactions = filesystem(tmp_path, candidate)
    cutover = plan(candidate)
    first_target = root / cutover.updates[0].output.target_path
    second_target = root / cutover.updates[1].output.target_path
    second_target.parent.chmod(0o500)
    try:
        with pytest.raises(
            ProjectRegistryCutoverInvalid, match="prior state was restored"
        ) as caught:
            apply_project_registry_cutover(root, REGISTRY_PATH, transactions, cutover)
    finally:
        second_target.parent.chmod(0o700)
    assert "atomic replacement failed" in str(caught.value.__cause__)
    assert not first_target.exists()
    assert not second_target.exists()
    assert not (root / REGISTRY_PATH).exists()


def test_cutover_rejects_registry_consumer_overlap(tmp_path: Path) -> None:
    """The canonical registry can never alias a declared consumer target."""
    candidate = registry()
    root, transactions = filesystem(tmp_path, candidate)
    cutover = plan(candidate)
    registry_path = cutover.updates[0].output.target_path

    with pytest.raises(ProjectRegistryCutoverInvalid, match="overlaps a target"):
        apply_project_registry_cutover(root, registry_path, transactions, cutover)


@pytest.mark.parametrize(
    ("changed_target", "match"),
    [("registry", "current registry"), ("consumer", "current consumer")],
)
def test_cutover_detects_a_target_changed_after_its_write(
    tmp_path: Path, changed_target: str, match: str
) -> None:
    """Post-write verification catches a target another writer removed after the cutover wrote it.

    The real cutover is held on leaving the registry directory's sync, after
    every target has been replaced and before the final verification; the test
    removes the chosen new file for real, so that target is back to its prior
    absence when the cutover verifies it, and the rollback removes the others.
    """
    candidate = registry()
    root, transactions = filesystem(tmp_path, candidate)
    cutover = plan(candidate)
    target = (
        root / REGISTRY_PATH
        if changed_target == "registry"
        else root / cutover.updates[0].output.target_path
    )

    def remove_the_new_target() -> None:
        assert target.exists()
        target.unlink()

    refusal, cause = held_cutover(
        root, transactions, StopRule("fsync", (root / REGISTRY_PATH).parent), remove_the_new_target
    )
    assert refusal == "registry cutover failed and prior state was restored"
    assert match in cause
    assert not (root / REGISTRY_PATH).exists()
    assert not any((root / update.output.target_path).exists() for update in cutover.updates)


def test_successor_verification_failure_restores_every_prior_byte(tmp_path: Path) -> None:
    """A successor consumer reverted by another writer restores every exact predecessor byte.

    The first cutover is applied; the successor runs held on leaving the
    registry directory's sync, after it has replaced every consumer and the
    registry. The test writes the first consumer's predecessor bytes back, as a
    concurrent reverting writer would, so the final verification fails and the
    rollback must restore the predecessor registry and consumers.
    """
    first = registry()
    root, transactions = filesystem(tmp_path, first)
    first_plan = plan(first)
    apply_project_registry_cutover(root, REGISTRY_PATH, transactions, first_plan)
    first_outputs = tuple(update.output for update in first_plan.updates)
    registry_target = root / REGISTRY_PATH
    reverted = root / first_outputs[0].target_path

    def revert_a_consumer() -> None:
        assert registry_target.read_bytes() != first.to_bytes()
        assert reverted.read_bytes() != first_outputs[0].to_bytes()
        reverted.write_bytes(first_outputs[0].to_bytes())

    refusal, cause = held_cutover(
        root,
        transactions,
        StopRule("fsync", registry_target.parent),
        revert_a_consumer,
        "successor",
    )
    assert refusal == "registry cutover failed and prior state was restored"
    assert "current consumer" in cause
    assert registry_target.read_bytes() == first.to_bytes()
    for output in first_outputs:
        assert (root / output.target_path).read_bytes() == output.to_bytes()


def test_invalid_prior_consumer_is_rejected_before_successor_snapshot(tmp_path: Path) -> None:
    """A successor never snapshots an invalid current consumer as trusted prior state."""
    first = registry()
    root, transactions = filesystem(tmp_path, first)
    first_plan = plan(first)
    apply_project_registry_cutover(root, REGISTRY_PATH, transactions, first_plan)
    first_outputs = tuple(update.output for update in first_plan.updates)
    changed_value = first.projects[0].to_dict()
    changed_value["visibility"] = "public"
    changed = ProjectRegistration.from_dict(changed_value, "project")
    second = ProjectRegistry.build(
        generated_at="2026-09-04T12:01:00.000000Z",
        previous_registry_sha256=first.registry_sha256,
        authority=authority(),
        groups=first.groups,
        projects=(changed,),
        consumers=first.consumers,
    )
    target = root / first_outputs[0].target_path
    target.write_text("{}", encoding="utf-8")
    target.chmod(0o600)

    with pytest.raises(ProjectRegistryCutoverInvalid, match="current consumer output is invalid"):
        apply_project_registry_cutover(
            root,
            REGISTRY_PATH,
            transactions,
            plan(second, previous_outputs=first_outputs),
        )


@pytest.mark.parametrize("external_registry", [False, True])
def test_cutover_surfaces_rollback_storage_failure(
    tmp_path: Path, external_registry: bool
) -> None:
    """A failed application never conceals failure to restore exact prior state.

    The second consumer's directory refuses its write for real. The cutover is
    held after the first consumer's write; the test then either makes that
    consumer's directory read-only, so the rollback cannot remove it, or writes
    the registry as an external owner, so the rollback cannot restore it.
    """
    candidate = registry()
    root, transactions = filesystem(tmp_path, candidate)
    cutover = plan(candidate)
    first_target = root / cutover.updates[0].output.target_path
    second_target = root / cutover.updates[1].output.target_path
    registry_target = root / REGISTRY_PATH

    def interfere() -> None:
        assert first_target.exists()
        if external_registry:
            # An owner-only file, like every registry the cutover itself writes.
            descriptor = os.open(registry_target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                handle.write("external-owner-write")
        else:
            first_target.parent.chmod(0o500)

    second_target.parent.chmod(0o500)
    try:
        refusal, _ = held_cutover(
            root, transactions, StopRule("fsync", first_target.parent), interfere
        )
    finally:
        second_target.parent.chmod(0o700)
        first_target.parent.chmod(0o700)
    assert "exact rollback also failed" in refusal
