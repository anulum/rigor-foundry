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
import warnings
from bisect import bisect_left
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from functools import cached_property
from threading import Thread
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


def _attempt(text: str, path: str) -> ast.Module | None:
    """Parse, or return ``None`` when the text is nested too deeply for the stack that is left."""
    with suppress(MemoryError, RecursionError):
        return ast.parse(text, filename=path)
    return None


def _attempt_apart(text: str, path: str) -> ast.Module | None:
    """Parse a text that was nested too deeply once more, in a thread of its own.

    Python 3.11 counts the calls around the parser against the same limit as the nesting of the
    text. A new thread has next to none, so no file is refused because its reader is deep in calls.
    """
    found: list[ast.Module | None] = [None]

    def attempt() -> None:
        with suppress(SyntaxError, ValueError):  # the first attempt has said why it is refused
            found.append(_attempt(text, path))

    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # the parser gave them in the first attempt
        thread = Thread(target=attempt)
        thread.start()
        thread.join()
    return found[-1]


def parse_python(text: str, path: str = "<unknown>") -> ast.Module:
    """Parse the text of a Python file that somebody else wrote.

    The parser of Python has four ways to refuse a text. For one that is nested too deeply it runs
    out of its own stack, and then one such file would end the scan of a whole repository. Such a
    text has a second attempt without the calls of the caller around it.

    Parameters
    ----------
    text : str
        The source.
    path : str, default="<unknown>"
        The name of the file in the messages and the warnings of the parser.

    Returns
    -------
    ast.Module
        The syntax tree. The parser runs under the warning filters of the caller.

    Raises
    ------
    SyntaxError
        This Python cannot parse the text, for whatever reason.
    """
    try:
        tree = _attempt(text, path) or _attempt_apart(text, path)
    except ValueError as error:  # a null byte before Python 3.12, or half of a surrogate pair
        raise SyntaxError("the source holds a character that the parser refuses") from error
    if tree is None:
        raise SyntaxError("the source is nested too deeply for the parser")
    return tree


class DeepVisitor(ast.NodeVisitor):
    """Visit the nodes of a tree of any depth, in the order of the source.

    The handlers are those of ``ast.NodeVisitor``. A node that one of them passes on waits in a
    list and not on the stack of Python, which is full after some hundred calls in a chain.
    """

    def __init__(self) -> None:
        self._waiting: list[ast.AST] = []

    def visit(self, node: ast.AST) -> None:
        """Let a handler pass one node on. Its turn comes when the handler is done."""
        self._waiting.append(node)

    def generic_visit(self, node: ast.AST) -> None:
        """Pass the children of a node on."""
        self._waiting.extend(ast.iter_child_nodes(node))

    def read(self, node: ast.AST) -> None:
        """Visit one node and all that its handlers pass on.

        Parameters
        ----------
        node : ast.AST
            The root of the part to visit.
        """
        self._waiting.append(node)
        while self._waiting:
            current = self._waiting.pop()
            before = len(self._waiting)
            getattr(self, f"visit_{type(current).__name__}", self.generic_visit)(current)
            self._waiting[before:] = reversed(self._waiting[before:])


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
