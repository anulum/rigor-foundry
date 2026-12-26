# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — one small change at a time in a module's operators and constants
"""Make every mutant of a Python module: the module with one operator or constant changed.

A comparison, a boolean or arithmetic operator, a truth value and a whole number have one
change each. Texts, fractions and type annotations have none, and neither has a statement
that is marked as excluded from coverage.

The operators and their changes come from ``tools/mutation_gate.py`` of SYNAPSE CHANNEL.
"""

from __future__ import annotations

import ast
from collections.abc import Container, Iterator, Mapping
from dataclasses import dataclass
from typing import Final, NamedTuple

from tools.coverage_exclusions import coverage_exclusions

# An order moves by its boundary, which is the case that tests miss.
_COMPARISONS: Final[Mapping[type[ast.cmpop], type[ast.cmpop]]] = {
    ast.Eq: ast.NotEq,
    ast.NotEq: ast.Eq,
    ast.Lt: ast.LtE,
    ast.LtE: ast.Lt,
    ast.Gt: ast.GtE,
    ast.GtE: ast.Gt,
    ast.Is: ast.IsNot,
    ast.IsNot: ast.Is,
    ast.In: ast.NotIn,
    ast.NotIn: ast.In,
}
_ARITHMETIC: Final[Mapping[type[ast.operator], type[ast.operator]]] = {
    ast.Add: ast.Sub,
    ast.Sub: ast.Add,
    ast.Mult: ast.Add,
    ast.FloorDiv: ast.Mult,
    ast.LShift: ast.RShift,
    ast.RShift: ast.LShift,
    ast.BitAnd: ast.BitOr,
    ast.BitOr: ast.BitAnd,
}


@dataclass(frozen=True)
class ModuleMutant:
    """One changed operator or constant and the whole module that has it."""

    line: int
    change: str
    source: str


class _Edit(NamedTuple):
    """One attribute of the tree that becomes another value."""

    line: int
    owner: ast.AST
    field: str
    value: object
    change: str


def _behaviour(node: ast.AST, excluded: Container[ast.AST | None]) -> Iterator[ast.AST]:
    """Yield the nodes that run, without annotations and excluded statements."""
    if node in excluded:
        return
    yield node
    for field, value in ast.iter_fields(node):
        if field in {"annotation", "returns"}:
            continue
        for child in value if isinstance(value, list) else [value]:
            if isinstance(child, ast.AST):
                yield from _behaviour(child, excluded)


def _comparison_edits(node: ast.Compare) -> Iterator[_Edit]:
    """Yield one edit for each comparison of a chain."""
    for index, operator in enumerate(node.ops):
        swapped = _COMPARISONS[type(operator)]
        value = [*node.ops[:index], swapped(), *node.ops[index + 1 :]]
        change = f"{type(operator).__name__} -> {swapped.__name__}"
        yield _Edit(node.lineno, node, "ops", value, change)


def _operator_edits(node: ast.AST) -> Iterator[_Edit]:
    """Yield the edit of a boolean, negating or arithmetic operator."""
    if isinstance(node, ast.BoolOp):
        joined = ast.Or if isinstance(node.op, ast.And) else ast.And
        change = f"{type(node.op).__name__} -> {joined.__name__}"
        yield _Edit(node.lineno, node, "op", joined(), change)
    elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        doubled = ast.UnaryOp(op=ast.Not(), operand=node.operand)
        yield _Edit(node.lineno, node, "operand", doubled, "Not -> removed")
    elif isinstance(node, ast.BinOp | ast.AugAssign) and type(node.op) in _ARITHMETIC:
        other = _ARITHMETIC[type(node.op)]
        change = f"{type(node.op).__name__} -> {other.__name__}"
        yield _Edit(node.lineno, node, "op", other(), change)


def _constant_edits(node: ast.Constant) -> Iterator[_Edit]:
    """Yield the edit of a truth value or a whole number."""
    if isinstance(node.value, bool):
        yield _Edit(
            node.lineno, node, "value", not node.value, f"{node.value} -> {not node.value}"
        )
    elif isinstance(node.value, int):
        raised = node.value + 1
        yield _Edit(node.lineno, node, "value", raised, f"{node.value} -> {raised}")


def _edits(node: ast.AST) -> Iterator[_Edit]:
    """Yield every edit of one node."""
    if isinstance(node, ast.Compare):
        yield from _comparison_edits(node)
    elif isinstance(node, ast.Constant):
        yield from _constant_edits(node)
    else:
        yield from _operator_edits(node)


def module_mutants(source: str) -> tuple[ModuleMutant, ...]:
    """Return every mutant of a module, in the order of its syntax tree.

    Parameters
    ----------
    source : str
        Text of the module.

    Returns
    -------
    tuple[ModuleMutant, ...]
        One mutant for each operator or constant that can change. Each one carries the whole
        changed module, written back from the syntax tree.
    """
    tree = ast.parse(source)
    found: list[ModuleMutant] = []
    excluded = {
        exclusion.statement
        for exclusion in coverage_exclusions(source, tree)
        if exclusion.kind == "cover"
    }
    edits = [edit for node in _behaviour(tree, excluded) for edit in _edits(node)]
    for edit in edits:
        original = getattr(edit.owner, edit.field)
        setattr(edit.owner, edit.field, edit.value)
        found.append(ModuleMutant(edit.line, edit.change, ast.unparse(tree) + "\n"))
        setattr(edit.owner, edit.field, original)
    return tuple(found)
