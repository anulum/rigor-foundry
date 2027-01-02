# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — cycles in a graph of dependencies
"""Find the cycles in a graph whose size and shape a scanned repository decides."""

from __future__ import annotations

from collections.abc import Iterator, Mapping


def dependency_cycles(graph: Mapping[str, tuple[str, ...]]) -> tuple[tuple[str, ...], ...]:
    """Return the groups of nodes that all depend on each other.

    Parameters
    ----------
    graph : Mapping[str, tuple[str, ...]]
        What each node depends on. A name that is no key depends on nothing.

    Returns
    -------
    tuple[tuple[str, ...], ...]
        The groups of two or more nodes, sorted, each with its names in order.
    """
    search = _Search(graph)
    for start in sorted(graph):
        search.follow(start)
    return tuple(sorted(search.cycles))


class _Search:
    """Visit each node once, as far into the graph as it goes, before the next one beside it.

    The algorithm is the one of R. Tarjan, "Depth-first search and linear graph algorithms",
    SIAM Journal on Computing 1 (1972) 146-160. It keeps its path in a list, because a chain of
    dependencies can be longer than Python lets functions call each other.
    """

    def __init__(self, graph: Mapping[str, tuple[str, ...]]) -> None:
        self.graph = graph
        self.cycles: list[tuple[str, ...]] = []
        self._order: dict[str, int] = {}
        self._lowest: dict[str, int] = {}
        self._waiting: dict[str, None] = {}
        self._path: list[tuple[str, Iterator[str]]] = []

    def follow(self, start: str) -> None:
        """Visit a node and everything that it depends on, unless that has been done."""
        if start not in self._order:
            self._enter(start)
        while self._path:
            node, targets = self._path[-1]
            target = next(targets, None)
            if target is None:
                self._leave(node)
            elif target not in self._order:
                self._enter(target)
            elif target in self._waiting:
                self._lowest[node] = min(self._lowest[node], self._order[target])

    def _enter(self, node: str) -> None:
        """Give a node the next number and put it at the end of the path."""
        self._order[node] = self._lowest[node] = len(self._order)
        self._waiting[node] = None
        self._path.append((node, iter(self.graph.get(node, ()))))

    def _leave(self, node: str) -> None:
        """Take the last node from the path, and its group when no earlier node belongs to it."""
        self._path.pop()
        if self._path:
            above = self._path[-1][0]
            self._lowest[above] = min(self._lowest[above], self._lowest[node])
        if self._lowest[node] != self._order[node]:
            return
        members = [self._waiting.popitem()[0]]
        while members[-1] != node:
            members.append(self._waiting.popitem()[0])
        if len(members) > 1:
            self.cycles.append(tuple(sorted(members)))
