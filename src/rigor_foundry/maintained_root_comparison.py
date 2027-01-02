# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — one declared root compared with its baseline
"""Compare the files of one declared root with those that its baseline retained."""

from __future__ import annotations

from dataclasses import dataclass

from .configured_inventory_inputs import ConfiguredRootInput
from .inventory_baseline import InventoryBaselineRoot
from .repository_file_inputs import RepositoryFileInputs
from .repository_inventory_rows import RepositoryFileRow, RepositoryIndexEntry

_COMPARED = ("kind", "mode", "byte_digest", "byte_count", "language", "role")


@dataclass(frozen=True)
class MaintainedRow:
    """One maintained path with its present content, or the former one of a deleted file."""

    root_id: str
    relative_path: str
    role: str
    language: str
    content_digest: str
    baseline_content_digest: str | None


@dataclass(frozen=True)
class RootComparison:
    """Every maintained path of one root and the paths that differ from the baseline."""

    rows: tuple[MaintainedRow, ...]
    changed_paths: frozenset[str]
    languages: frozenset[str]
    roles: frozenset[str]


def compare_root(before: InventoryBaselineRoot, current: ConfiguredRootInput) -> RootComparison:
    """Unite the paths of the baseline, the index and the files of a root.

    Parameters
    ----------
    before : InventoryBaselineRoot
        Retained earlier files of the root.
    current : ConfiguredRootInput
        What was observed of the same root now.

    Returns
    -------
    RootComparison
        One row for each path, sorted, and the changed paths from the host root on.

    Raises
    ------
    ValueError
        If a merge is unfinished, or a path has no readable content or no classification.
    """
    actual = current.inputs
    staged: dict[str, RepositoryIndexEntry] = {}
    if isinstance(actual, RepositoryFileInputs):
        if actual.git.index.unmerged_paths:
            raise ValueError("unmerged inventory stages hold maintained completeness")
        files = actual.current_files
        staged = {row.relative_path: row for row in actual.git.index.entries}
    else:
        files = actual.files
    old = {row.relative_path: row for row in before.files}
    present = {row.relative_path: row for row in files}
    rows: list[MaintainedRow] = []
    changed: set[str] = set()
    classified: set[tuple[str, str]] = set()
    for path in sorted(old.keys() | present.keys() | staged.keys()):
        original, now = old.get(path), present.get(path)
        row = _row(current.root.root_id, path, original, now)
        rows.append(row)
        classified.add((row.language, row.role))
        if original is not None:
            classified.add(_classification(original, "before-classification", row.root_id))
        if _differs(original, now) or (
            isinstance(actual, RepositoryFileInputs)
            and _differs_in_the_index(original, staged.get(path))
        ):
            changed.add(current.root.canonical_path + "/" + path)
    return RootComparison(
        tuple(rows),
        frozenset(changed),
        frozenset(language for language, _ in classified),
        frozenset(role for _, role in classified),
    )


def _row(
    root_id: str, path: str, original: RepositoryFileRow | None, now: RepositoryFileRow | None
) -> MaintainedRow:
    """Take the present file, or the former one when it was deleted, and require its facts."""
    effective = now if now is not None and now.kind != "deleted" else original
    former = None if original is None else original.byte_digest
    if (
        effective is None
        or effective.byte_digest is None
        or (original is not None and former is None)
    ):
        raise ValueError(f"maintained byte history is unresolved: {root_id}/{path}")
    language, role = _classification(effective, "classification", root_id)
    return MaintainedRow(root_id, path, role, language, effective.byte_digest, former)


def _classification(row: RepositoryFileRow, kind: str, root_id: str) -> tuple[str, str]:
    """Return the language and the role of a file, both of which must be known."""
    if row.language is None or row.role is None:
        raise ValueError(f"maintained {kind} is unresolved: {root_id}/{row.relative_path}")
    return row.language, row.role


def _differs(original: RepositoryFileRow | None, now: RepositoryFileRow | None) -> bool:
    """Say whether a file came, went or changed since the baseline."""
    if original is None or now is None:
        return True
    return any(getattr(original, name) != getattr(now, name) for name in _COMPARED)


def _differs_in_the_index(
    original: RepositoryFileRow | None, staged: RepositoryIndexEntry | None
) -> bool:
    """Say whether the index holds another object or mode than the baseline."""
    before = None if original is None else (original.mode, original.object_id)
    return before != (None if staged is None else (staged.mode, staged.object_id))
