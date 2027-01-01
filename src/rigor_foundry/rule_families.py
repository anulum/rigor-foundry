# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — one pass of the rule families over the tracked files
"""Hand every tracked file, read and parsed once, to all rule families that judge files."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Protocol

from .git_inventory import GitInventory
from .models import Candidate
from .source_file import SourceFile

FileJudge = Callable[[SourceFile], Iterable[Candidate]]


class RuleFamily(Protocol):
    """Rules that read the files of a repository one by one."""

    def read(self, source: SourceFile) -> None:
        """Take what the rules need from one file, without keeping its syntax tree."""
        ...

    def candidates(self) -> tuple[Candidate, ...]:
        """Return what the rules found in all files that were read."""
        ...


class FileFamily:
    """Rules that judge each file by itself.

    Parameters
    ----------
    judge : FileJudge
        Returns the candidates of one file.
    """

    def __init__(self, judge: FileJudge) -> None:
        self._judge = judge
        self._found: list[Candidate] = []

    def read(self, source: SourceFile) -> None:
        """Judge one file and keep its candidates."""
        self._found.extend(self._judge(source))

    def candidates(self) -> tuple[Candidate, ...]:
        """Return the candidates in the order of the files."""
        return tuple(self._found)


def scan_files(inventory: GitInventory, *families: RuleFamily) -> tuple[Candidate, ...]:
    """Read each tracked file once and return the candidates of every family.

    The syntax trees of a large repository do not fit into memory together, and to parse a
    file again for each family costs more than all the rules. Therefore the files are the
    outer loop, and a tree is dropped before the next file is parsed.

    Parameters
    ----------
    inventory : GitInventory
        Exact Git-tracked repository inventory.
    *families : RuleFamily
        The families, each used for this one scan only.

    Returns
    -------
    tuple[Candidate, ...]
        The candidates of the first family, then those of the second, and so on.
    """
    for item in inventory.files:
        source = SourceFile(item)
        for family in families:
            family.read(source)
    return tuple(candidate for family in families for candidate in family.candidates())
