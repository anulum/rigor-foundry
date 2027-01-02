# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — one opening and one closing read for everything observed inside
"""Share the opening read of a source between observers and repeat it once at the end."""

from __future__ import annotations

import os
from collections.abc import Callable, Hashable, Iterator
from contextlib import AbstractContextManager, ExitStack, contextmanager
from pathlib import Path
from typing import TypeVar, cast

from .stable_reads import open_directory_no_follow, require_named_directory

Observed = TypeVar("Observed")


class ObservationScope:
    """Hold what was read at the opening until the same reads agree at the closing.

    An observation states facts about sources and has to show that they stayed the same
    while it read them. Observers that use each other would each look twice, and the one
    below twice for each look of the one above. Within one scope each source is read once
    when it is first needed and once more at the end.

    A scope comes from ``observation_scope``. A function that got one from its caller
    returns values that are not proven yet: only the function that opened the scope may
    hand a result on, after the closing. What is read must be immutable, and what has an
    effect never relies on a scope: it looks at its sources itself, directly before.
    """

    def __init__(self) -> None:
        self._held: dict[tuple[Hashable, ...], tuple[object, Callable[[], object], str]] = {}
        self._derived: dict[tuple[Hashable, ...], object] = {}
        self._retained: list[int] = []
        self._around: set[tuple[Hashable, ...]] = set()
        self._blocks = ExitStack[bool | None]()
        self._reading = True

    def read(
        self, key: tuple[Hashable, ...], source: Callable[[], Observed], *, refusal: str
    ) -> Observed:
        """Return the opening read of a source, and make it when nobody has yet.

        Parameters
        ----------
        key : tuple[Hashable, ...]
            Kind of the source and everything that the read depends on, such as its path
            and its limits. Two reads with one key are the same read.
        source : Callable[[], Observed]
            The complete read. It runs again at the closing and must not use the scope.
        refusal : str
            Text of the error when the closing read differs.

        Returns
        -------
        Observed
            The value of the opening read.

        Notes
        -----
        A scope that is closing or has ended refuses, because nothing would repeat the read.
        """
        self._require_opening()
        if key not in self._held:
            self._held[key] = (source(), source, refusal)
        return cast(Observed, self._held[key][0])

    def derived(self, key: tuple[Hashable, ...], compute: Callable[[], Observed]) -> Observed:
        """Return a value that follows from reads of this scope, and compute it once.

        Parameters
        ----------
        key : tuple[Hashable, ...]
            Kind of the value and everything that it depends on.
        compute : Callable[[], Observed]
            Computes an immutable value from reads that it makes through this scope and from
            nothing else that can change. The closing repeats those reads and not this.

        Returns
        -------
        Observed
            The value, which is proven when the scope has closed.
        """
        self._require_opening()
        if key not in self._derived:
            self._derived[key] = compute()
        return cast(Observed, self._derived[key])

    def directory(self, path: Path, *, refusal: str) -> None:
        """Require that a path names the same directory at the opening and at the closing.

        The scope keeps the directory open until it ends, so this is for the one directory
        that encloses everything else. A read of one of many directories states itself which
        one it read.

        Parameters
        ----------
        path : Path
            Absolute path of a directory. What is in it belongs to other reads.
        refusal : str
            Text of the error when the path names another directory at the closing.
        """
        self._require_opening()
        key = ("directory", path)
        if key not in self._held:
            # While it is open, no new directory can get its number.
            descriptor = open_directory_no_follow(path)
            self._retained.append(descriptor)

            def named() -> tuple[int, int]:
                """Compare what the path names now with the directory that is held."""
                return require_named_directory(descriptor, path, refusal=refusal)

            self._held[key] = (named(), named, refusal)

    def around(
        self, key: tuple[Hashable, ...], block: Callable[[], AbstractContextManager[None]]
    ) -> None:
        """Enter a block once and leave it after the last read of the closing.

        A program that many reads start is proven this way at both ends of the scope and not
        at both ends of each read. Ask for it before the first read that relies on it.

        Parameters
        ----------
        key : tuple[Hashable, ...]
            What the block is about, such as the runner of a program. One key is entered once.
        block : Callable[[], AbstractContextManager[None]]
            Makes the context manager. An error at its end refuses the scope, also when the
            body failed before, whose error is then the context of the new one.
        """
        self._require_opening()
        if key not in self._around:
            self._blocks.enter_context(block())
            self._around.add(key)

    def _require_opening(self) -> None:
        """Refuse a source that nobody would read again."""
        if not self._reading:
            raise RuntimeError("an observation scope that closes takes no further source")

    def _close(self) -> None:
        """Repeat every read, the last one first, and refuse the first difference."""
        self._reading = False
        for opening, source, refusal in reversed(self._held.values()):
            if source() != opening:
                raise ValueError(refusal)

    def _release(self) -> None:
        """Take no further source and let the directories go."""
        self._reading = False
        while self._retained:
            os.close(self._retained.pop())


@contextmanager
def observation_scope(outer: ObservationScope | None = None) -> Iterator[ObservationScope]:
    """Use the scope of the caller, or open one here and close it when the body ends.

    Parameters
    ----------
    outer : ObservationScope | None, default=None
        Scope of the caller, which closes it. Without one the body gets a scope of its own.

    Yields
    ------
    ObservationScope
        The scope for the reads of the body.

    Notes
    -----
    A source that differs at the closing raises ``ValueError`` with the text of its read. A
    body that fails is not closed: its own error stands, and no result leaves it. Only the end
    of a block that the scope holds open can replace that error.
    """
    if outer is not None:
        yield outer
        return
    scope = ObservationScope()
    try:
        with scope._blocks:
            yield scope
            scope._close()
    finally:
        scope._release()


def require_open_owner(
    scope: ObservationScope | None, owner: Hashable, require: Callable[[], None]
) -> None:
    """Refuse an owner that its host has closed, now and again when the scope closes.

    Parameters
    ----------
    scope : ObservationScope | None
        Scope that holds what the owner answers. Without one the owner is asked once, now.
    owner : Hashable
        The owner itself.
    require : Callable[[], None]
        Raises when the owner is closed.

    Notes
    -----
    An owner reads its sources through a scope, and its closing would not notice that the owner
    itself was closed in between: the sources are borrowed and stay open.
    """
    require()
    if scope is not None:
        scope.read(("open owner", owner), require, refusal="the owner of a source was closed")
