# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the syntax nodes of a Python file by kind
"""Find the nodes of a parsed Python file by their kind, with one walk for all readers."""

from __future__ import annotations

import ast
from bisect import bisect_left
from collections.abc import Callable, Mapping, Sequence
from functools import cached_property
from typing import Final, TypeVar, cast

_Node = TypeVar("_Node", bound=ast.AST)

# What these fields hold is no node that a rule reads: a name, a number, or a mark such as
# ``Load`` or ``Add``, of which the parser keeps one object for all its uses.
_PLAIN_FIELDS: Final = frozenset(
    {
        "arg",
        "asname",
        "attr",
        "conversion",
        "ctx",
        "id",
        "is_async",
        "kind",
        "kwd_attrs",
        "level",
        "module",
        "op",
        "ops",
        "rest",
        "simple",
        "str",
        "type_comment",
    }
)
_FUNCTIONS: Final = (ast.FunctionDef, ast.AsyncFunctionDef)


def _child_fields(kind: type[ast.AST]) -> tuple[str, ...]:
    """Return the fields of one kind of node that can hold other nodes, the last one first."""
    if kind is ast.Constant:  # its value is the text or the number itself
        return ()
    named = kind.__name__ == "TypeAlias"  # the only kind whose name is a node
    return tuple(
        name
        for name in reversed(kind._fields)
        if name not in _PLAIN_FIELDS and (named or name != "name")
    )


class _End:
    """Stands behind the nodes of a function while they wait to be read."""

    def __init__(self, function: ast.AST, start: int) -> None:
        self.function = function
        self.start = start


class SyntaxNodes:
    """The nodes of a parsed file by kind, found in one walk.

    A node comes before everything inside it, so the nodes of a function have neighbouring
    places. Marks without a place in the file, such as ``Load``, ``Add`` and ``Eq``, are left
    out.

    Parameters
    ----------
    tree : ast.Module
        The parsed file.
    """

    def __init__(self, tree: ast.Module) -> None:
        self.tree = tree
        self._found: dict[type[ast.AST], list[ast.AST]] = {}
        self._places: dict[type[ast.AST], list[int]] = {}
        self._spans: dict[ast.AST, tuple[int, int]] = {}
        self._walk()

    def _walk(self) -> None:
        """Sort every node under its kind and note where each function begins and ends."""
        known: dict[
            type, tuple[tuple[str, ...], Callable[[ast.AST], None], Callable[[int], None]]
        ] = {}
        place = 0
        pending: list[object] = [self.tree]
        while pending:
            node = pending.pop()
            kind = node.__class__
            entry = known.get(kind)
            if entry is None:
                if isinstance(node, _End):
                    self._spans[node.function] = (node.start, place)
                    continue
                if not isinstance(node, ast.AST):  # a name in a list of names
                    continue
                found = self._found[type(node)] = []
                places = self._places[type(node)] = []
                entry = known[kind] = (_child_fields(type(node)), found.append, places.append)
            fields, keep, mark = entry
            keep(cast("ast.AST", node))
            mark(place)
            if kind in _FUNCTIONS:
                pending.append(_End(cast("ast.AST", node), place))
            place += 1
            for name in fields:
                value = getattr(node, name)
                if value.__class__ is list:
                    pending.extend(value[::-1])
                elif value is not None:
                    pending.append(value)

    def nodes(self, kind: type[_Node]) -> Sequence[_Node]:
        """Return every node of one kind, in the order of the tree.

        The tree keeps the parts of a statement in the order of the file, save for a few: the
        decorators of a function come after its body, and the values of a dictionary after all
        its keys.

        Parameters
        ----------
        kind : type[_Node]
            A concrete kind of node, such as ``ast.Call``.

        Returns
        -------
        Sequence[_Node]
            The nodes; a node comes before those inside it.
        """
        return cast("Sequence[_Node]", self._found.get(kind, ()))

    def below(
        self, function: ast.FunctionDef | ast.AsyncFunctionDef, kind: type[_Node]
    ) -> Sequence[_Node]:
        """Return the nodes of one kind that belong to a function of this file.

        Parameters
        ----------
        function : ast.FunctionDef | ast.AsyncFunctionDef
            A function of this file. Its decorators, defaults and annotations belong to it.
        kind : type[_Node]
            A concrete kind of node.

        Returns
        -------
        Sequence[_Node]
            The nodes in the order of the tree, the function itself among them if it is asked
            for its own kind.
        """
        start, end = self._spans[function]
        places = self._places.get(kind, [])
        first = bisect_left(places, start)
        return self.nodes(kind)[first : bisect_left(places, end, first)]

    @cached_property
    def parents(self) -> Mapping[ast.AST, ast.AST]:
        """The node around each node of the file. Made at the first question."""
        parents: dict[ast.AST, ast.AST] = {}
        for kind, found in self._found.items():
            fields = _child_fields(kind)
            for node in found if fields else ():
                for name in fields:
                    value = getattr(node, name)
                    for child in value if value.__class__ is list else (value,):
                        if isinstance(child, ast.AST):
                            parents[child] = node
        return parents
