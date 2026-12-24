# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — what the complexity and the docstring budget share
"""Name the definitions of a module, and read a file of a base commit.

The budget gates record findings under a file and the qualified name of a class or a
function, and they compare the record with the one in a base commit.
"""

from __future__ import annotations

import ast
from collections import Counter
from pathlib import Path

from tools._repository import run

Definition = tuple[str, str]
"""The path of a file and the qualified name of a class or function in it."""


def definition_names(source: bytes) -> dict[int, str]:
    """Return the qualified name of the innermost class or function around each line.

    Parameters
    ----------
    source : bytes
        A Python module.

    Returns
    -------
    dict[int, str]
        The names, such as ``Class.method`` or ``outer.inner``, by line number. The second
        definition of a name is ``name#2``, so that each has its own entry in a record. An
        overload has the name of its implementation. A line outside every definition has
        none.
    """
    names: dict[int, str] = {}
    seen: Counter[str] = Counter()
    pending: list[tuple[ast.AST, str]] = [(ast.parse(source), "")]
    while pending:
        node, prefix = pending.pop()
        if isinstance(node, ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef):
            name = prefix + node.name
            seen[name] += not any(
                ast.unparse(decorator).endswith("overload") for decorator in node.decorator_list
            )
            if seen[name] > 1:
                name = f"{name}#{seen[name]}"
            names.update(dict.fromkeys(range(node.lineno, (node.end_lineno or 0) + 1), name))
            prefix = f"{name}."
        pending += [(child, prefix) for child in reversed(list(ast.iter_child_nodes(node)))]
    return names


def text_at(root: Path, base: str, path: str) -> str | None:
    """Return the text of a file in a commit.

    Parameters
    ----------
    root : Path
        The repository root.
    base : str
        The commit.
    path : str
        The path of the file.

    Returns
    -------
    str | None
        The text, or None when the commit does not hold the file.

    Raises
    ------
    ValueError
        If Git cannot read the commit.
    """
    listed = run("git", "ls-tree", "--name-only", base, path, cwd=root)
    if listed.returncode != 0:
        raise ValueError(f"cannot read the base {base}: {listed.stderr.strip()}")
    return run("git", "show", f"{base}:{path}", cwd=root).stdout if listed.stdout else None
