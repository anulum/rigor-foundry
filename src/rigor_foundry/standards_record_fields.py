# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the strict members of surface inventories and generation records
"""Read the members of a surface inventory or a generation record strictly.

Every record and inventory RIGOR reads names exactly its members, at every depth,
and each value has one exact form. These helpers refuse anything else with a
:class:`GenerationRecordError`, and read the committed tree entries a record names.
"""

from __future__ import annotations

import hashlib
import os
import re
from collections.abc import Mapping
from typing import Final

from .tier0_repository import CommittedTree

HEX64: Final = re.compile(r"[0-9a-f]{64}")
COMMIT: Final = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
REGULAR_MODES: Final = ("100644", "100755")


class GenerationRecordError(ValueError):
    """An inventory, generation record or pin that is malformed or cannot be paired."""


def record_object(value: object, names: frozenset[str], what: str) -> Mapping[str, object]:
    """Return an object with exactly the named members, or refuse it.

    Parameters
    ----------
    value : object
        The decoded JSON value.
    names : frozenset[str]
        The members it must have, no more and no fewer.
    what : str
        What the value is, for the refusal.

    Returns
    -------
    Mapping[str, object]
        The object.

    Raises
    ------
    GenerationRecordError
        When the value is not an object with exactly those members.
    """
    if not isinstance(value, dict) or set(value) != names:
        raise GenerationRecordError(f"{what} must be an object with exactly {sorted(names)}")
    return value


def record_text(value: object, what: str, pattern: re.Pattern[str] | None = None) -> str:
    """Return a non-empty string, matching ``pattern`` when one is given, or refuse it.

    Parameters
    ----------
    value : object
        The decoded JSON value.
    what : str
        What the value is, for the refusal.
    pattern : re.Pattern[str] | None
        The form the whole string must have, if any.

    Returns
    -------
    str
        The string.

    Raises
    ------
    GenerationRecordError
        When the value is not such a string.
    """
    if not isinstance(value, str) or not value or (pattern and not pattern.fullmatch(value)):
        raise GenerationRecordError(f"{what} is malformed")
    return value


def tree_entry(tree: CommittedTree, commit: str, path: str) -> tuple[str, str] | None:
    """Return the mode and object id of the entry at ``path`` in ``commit``, if there is one.

    Parameters
    ----------
    tree : CommittedTree
        The repository.
    commit : str
        A commit it holds.
    path : str
        The exact path of the entry, from the root of the tree.

    Returns
    -------
    tuple[str, str] | None
        The entry's mode and object id, or ``None`` when ``commit`` has no entry
        there or Git cannot read it.
    """
    completed = tree.runner.run(
        tree.path,
        "-c",
        f"safe.directory={tree.path}",
        "ls-tree",
        "-z",
        commit,
        "--",
        path,
        check=False,
    )
    fields = completed.stdout.partition(b"\t")[0].split(b" ")
    if completed.returncode != 0 or len(fields) != 3:
        return None
    return fields[0].decode(), fields[2].decode()


def regular_blob_id(tree: CommittedTree, commit: str, path: str) -> str | None:
    """Return the blob id of a regular file, executable or not, at ``path`` in ``commit``.

    Parameters
    ----------
    tree : CommittedTree
        The repository.
    commit : str
        A commit it holds.
    path : str
        The exact path, from the root of the tree.

    Returns
    -------
    str | None
        The blob id, or ``None`` when the entry is absent or not a regular file.
    """
    entry = tree_entry(tree, commit, path)
    return entry[1] if entry is not None and entry[0] in REGULAR_MODES else None


def blob_id(data: bytes, length: int) -> str:
    """Return Git's object id of a blob, in the hash its length names.

    Parameters
    ----------
    data : bytes
        The blob's bytes.
    length : int
        40 for SHA-1, otherwise SHA-256.

    Returns
    -------
    str
        The hexadecimal object id.
    """
    header = f"blob {len(data)}\0".encode() + data
    return (
        hashlib.sha1(header, usedforsecurity=False) if length == 40 else hashlib.sha256(header)
    ).hexdigest()


def tracked_blob_ids(tree: CommittedTree) -> dict[str, str]:
    """Return every tracked regular file's blob id at the tree's revision, by lossless path.

    Parameters
    ----------
    tree : CommittedTree
        The repository at its revision.

    Returns
    -------
    dict[str, str]
        Each regular file's path, decoded with :func:`os.fsdecode`, and blob id.
    """
    completed = tree.runner.run(
        tree.path,
        "-c",
        f"safe.directory={tree.path}",
        "ls-tree",
        "-r",
        "-z",
        tree.revision,
        check=False,
    )
    ids: dict[str, str] = {}
    for item in completed.stdout.split(b"\0"):
        meta, _tab, name = item.partition(b"\t")
        fields = meta.split(b" ")
        if len(fields) == 3 and fields[0].decode() in REGULAR_MODES:
            ids[os.fsdecode(name)] = fields[2].decode()
    return ids


__all__ = [
    "COMMIT",
    "HEX64",
    "REGULAR_MODES",
    "GenerationRecordError",
    "blob_id",
    "record_object",
    "record_text",
    "regular_blob_id",
    "tracked_blob_ids",
    "tree_entry",
]
