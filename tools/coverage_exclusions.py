# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — statements that a comment takes out of the coverage measurement
"""Find each statement that a ``pragma`` comment takes out of the coverage measurement.

The comment may stand on any line of a statement's head, because the formatter breaks a long
condition over several lines. coverage.py reads lines and not comments, so it also obeys the
words after another remark or inside a string, and this module follows it.
"""

from __future__ import annotations

import ast
import io
import re
from typing import Final, NamedTuple

PRAGMA: Final = re.compile(
    r"#\s*(?:pragma|PRAGMA)[:\s]?\s*(?:no|NO)\s*(cover|COVER|branch|BRANCH)"
)
"""The two patterns of coverage.py, which searches each line and knows no comments."""


class Exclusion(NamedTuple):
    """One comment and the statement that it takes out.

    Attributes
    ----------
    line : int
        Line of the comment.
    kind : str
        ``cover`` for the whole statement, ``branch`` for its missing branches alone.
    symbol : str
        The function, or class and method, that holds the statement; empty outside both.
    statement : ast.stmt | ast.ExceptHandler | None
        The statement, or ``None`` when the comment stands at none, as beside an ``else``.
    """

    line: int
    kind: str
    symbol: str
    statement: ast.stmt | ast.ExceptHandler | None


def _last_line_of_head(node: ast.stmt | ast.ExceptHandler) -> int:
    """Return the last line before the body of ``node``, or its last line without one."""
    body: list[ast.stmt] = getattr(node, "body", [])
    if body:
        return max(node.lineno, body[0].lineno - 1)
    return node.end_lineno or node.lineno


def _symbol(tree: ast.Module, line: int) -> str:
    """Return the dotted name of the outermost function that holds ``line``."""
    names: list[str] = []
    body: list[ast.stmt] = tree.body
    while True:
        holder = next(
            (
                node
                for node in body
                if isinstance(node, ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef)
                and node.lineno <= line <= (node.end_lineno or node.lineno)
            ),
            None,
        )
        if holder is None:
            return ".".join(names)
        names.append(holder.name)
        if not isinstance(holder, ast.ClassDef):
            return ".".join(names)
        body = holder.body


def coverage_exclusions(source: str, tree: ast.Module) -> list[Exclusion]:
    """Return every comment that takes code out of the coverage measurement.

    Parameters
    ----------
    source : str
        Text of the module.
    tree : ast.Module
        The syntax tree of the same text; the statements returned are its nodes.

    Returns
    -------
    list[Exclusion]
        One entry for each comment, in the order of the lines.
    """
    heads = [node for node in ast.walk(tree) if isinstance(node, ast.stmt | ast.ExceptHandler)]
    found: list[Exclusion] = []
    for line, text in enumerate(io.StringIO(source, newline=None), start=1):
        pragma = PRAGMA.search(text)
        if pragma is None:
            continue
        beside_code = bool(text[: pragma.start()].strip())
        holders = [
            node
            for node in heads
            if beside_code and node.lineno <= line <= _last_line_of_head(node)
        ]
        # The walk gives a statement before those within it, and max() keeps the first.
        statement = max(holders, key=lambda node: node.lineno, default=None)
        found.append(Exclusion(line, pragma[1].lower(), _symbol(tree, line), statement))
    return found
