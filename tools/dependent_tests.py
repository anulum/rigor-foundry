# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — choice of the tests that reach another distribution
"""Print the test files that exercise the package's dependencies.

A test with other versions of the dependencies says something only where the package uses
them. A test file is chosen when it imports a module of the package that itself imports
something which neither Python nor the package provides.
"""

from __future__ import annotations

import ast
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Final

from tools._repository import ROOT

PACKAGE: Final = "rigor_foundry"


def _imports(path: Path) -> Iterator[str]:
    """Yield the full name of everything that a file imports; a relative name starts with a dot."""
    for node in ast.walk(ast.parse(path.read_bytes(), str(path))):
        if isinstance(node, ast.Import):
            yield from (alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            origin = "." * node.level + (node.module or "")
            yield from (f"{origin}.{alias.name}" for alias in node.names)


def dependent_tests(root: Path = ROOT) -> list[str]:
    """Return the test files that reach a dependency through one module of the package.

    Parameters
    ----------
    root : Path, default=ROOT
        The repository, with ``src`` and ``tests``.

    Returns
    -------
    list[str]
        The paths below the repository, sorted.
    """
    own = {"", PACKAGE, *sys.stdlib_module_names}
    borrowing = {
        path.stem
        for path in (root / "src" / PACKAGE).rglob("*.py")
        if any(name.partition(".")[0] not in own for name in _imports(path))
    }
    return [
        path.relative_to(root).as_posix()
        for path in sorted((root / "tests").glob("test_*.py"))
        if any(
            parts[0] == PACKAGE and borrowing.intersection(parts[1:])
            for parts in (name.split(".") for name in _imports(path))
        )
    ]


if __name__ == "__main__":
    print("\n".join(dependent_tests()))
