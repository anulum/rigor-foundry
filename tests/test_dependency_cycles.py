# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the cycles in a graph of dependencies
"""Compare the cycles with their definition, and follow chains longer than the stack of Python."""

from __future__ import annotations

import sys
from itertools import pairwise

from hypothesis import given
from hypothesis import strategies as st

from rigor_foundry.dependency_cycles import dependency_cycles

NAMES = "abcdefg"
GRAPHS = st.dictionaries(
    st.sampled_from(NAMES), st.lists(st.sampled_from(NAMES), max_size=5).map(tuple), max_size=7
)
"""Small graphs with every shape: names without an entry, repeated ones and loops of one node."""


def _reached(graph: dict[str, tuple[str, ...]], start: str) -> set[str]:
    """Return everything that a node depends on, directly or through others."""
    found: set[str] = set()
    pending = [*graph.get(start, ())]
    while pending:
        node = pending.pop()
        if node not in found:
            found.add(node)
            pending.extend(graph.get(node, ()))
    return found


@given(GRAPHS)
def test_a_group_holds_the_nodes_that_depend_on_each_other(
    graph: dict[str, tuple[str, ...]],
) -> None:
    """The definition, applied to every pair of nodes, gives the same groups.

    Parameters
    ----------
    graph : dict[str, tuple[str, ...]]
        What each node depends on.
    """
    reached = {node: _reached(graph, node) for node in NAMES}
    groups = {
        tuple(other for other in NAMES if other in reached[node] and node in reached[other])
        for node in NAMES
    }
    assert dependency_cycles(graph) == tuple(sorted(group for group in groups if len(group) > 1))


def test_a_chain_is_followed_beyond_the_stack_of_python() -> None:
    """A row of nodes has no cycle; one more dependency makes all of them one."""
    length = 20 * sys.getrecursionlimit()
    names = [f"node{number:06d}" for number in range(length)]
    row = {name: (after,) for name, after in pairwise(names)}
    assert dependency_cycles(row) == ()
    assert dependency_cycles({**row, names[-1]: (names[0],)}) == (tuple(names),)
