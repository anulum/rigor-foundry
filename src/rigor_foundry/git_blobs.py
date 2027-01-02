# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — many Git blobs with few starts of Git
"""Read the blobs of a repository in groups and check each against its identity."""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import Final

from .git_provenance import GitRunner

MAX_GROUP_BYTES: Final = 8 * 1024 * 1024
"""Bytes of the blobs that one answer of Git holds, unless a single one is larger.

The line before each blob and the line end after it come on top of this."""


def git_blob_identity(payload: bytes, object_format: str) -> str:
    """Derive the identity that Git gives to a blob with these bytes."""
    digest = hashlib.new(object_format)
    digest.update(f"blob {len(payload)}\0".encode("ascii"))
    digest.update(payload)
    return digest.hexdigest()


def read_git_blobs(
    runner: GitRunner,
    root: Path,
    cwd: Path,
    identities: Iterable[str],
    *,
    object_format: str,
    maximum_blob: int,
    charge: Callable[[int], None],
    leave_larger: bool = False,
) -> Iterator[tuple[str, bytes]]:
    """Yield each blob once, in the order in which its identity first comes.

    Git names the size of every blob first, in an answer whose length is limited by the
    number of names and charged after it was read. The blobs are then read in groups whose
    answers have a length that is known, and charged, before they are read.

    Parameters
    ----------
    runner : GitRunner
        Actual Git runner selected under the host's trust policy.
    root : Path
        Root of the repository, which Git may trust for this read.
    cwd : Path
        Folder in which Git runs, such as an open descriptor of the root.
    identities : Iterable[str]
        Full identities of blobs. One that is named twice is read once.
    object_format : str
        ``sha1`` or ``sha256``, the format of the identities.
    maximum_blob : int
        Largest accepted blob.
    charge : Callable[[int], None]
        Counts bytes of output, and refuses when there are too many.
    leave_larger : bool, default=False
        Leave out a blob that is too large, for a caller that reads it in another way.

    Yields
    ------
    tuple[str, bytes]
        The identity and the bytes, which were hashed and agree.

    Raises
    ------
    ValueError
        If an object is missing or no blob, is too large and not left out, or has other
        bytes than its identity says.
    """
    names = list(dict.fromkeys(identities))

    def ask(option: str, asked: list[str], length: int) -> bytes:
        """Give Git the names and take an answer of at most this length."""
        return runner.run(
            cwd,
            *("-c", f"safe.directory={root}", "cat-file", option),
            output_limit=length,
            standard_input="".join(f"{name}\n" for name in asked).encode("ascii"),
        ).stdout

    if not names:
        return
    # The longest line is an identity, the word and a size that the limit still allows.
    longest = len(names[0]) + len(f" blob {2**63}\n")
    described = ask("--batch-check", names, longest * len(names))
    charge(len(described))
    lines = described.decode("ascii").split("\n")[:-1]
    if len(lines) != len(names):
        raise ValueError("Git does not describe each blob that was asked for")
    group: list[str] = []
    answers: list[int] = []
    held = 0
    for name, line in zip(names, lines, strict=True):
        size = _blob_size(name, line)
        if size > maximum_blob and leave_larger:
            continue
        if size > maximum_blob:
            raise ValueError("a baseline blob exceeds the byte budget of one source")
        if group and held + size > MAX_GROUP_BYTES:
            yield from _group(ask, group, answers, object_format, charge)
            group, answers, held = [], [], 0
        group.append(name)
        answers.append(size)
        held += size
    if group:
        yield from _group(ask, group, answers, object_format, charge)


def _blob_size(name: str, line: str) -> int:
    """Read the size from Git's description of the blob with this name."""
    prefix = f"{name} blob "
    size = line.removeprefix(prefix)
    if not line.startswith(prefix) or not size.isdecimal():
        raise ValueError(f"Git has no blob {name}")
    return int(size)


def _group(
    ask: Callable[[str, list[str], int], bytes],
    names: list[str],
    sizes: list[int],
    object_format: str,
    charge: Callable[[int], None],
) -> Iterator[tuple[str, bytes]]:
    """Read one group, whose answer consists of a line, the bytes and a line end for each."""
    heads = [
        f"{name} blob {size}\n".encode("ascii") for name, size in zip(names, sizes, strict=True)
    ]
    length = sum(len(head) + size + 1 for head, size in zip(heads, sizes, strict=True))
    charge(length)
    answer = ask("--batch", names, length)
    start = 0
    for name, head, size in zip(names, heads, sizes, strict=True):
        begin, end = start + len(head), start + len(head) + size
        if answer[start:begin] != head or answer[end : end + 1] != b"\n":
            raise ValueError("Git answers for another blob than it was asked for")
        payload = answer[begin:end]
        if git_blob_identity(payload, object_format) != name:
            raise ValueError("baseline blob bytes differ from the Git object identity")
        yield name, payload
        start = end + 1
