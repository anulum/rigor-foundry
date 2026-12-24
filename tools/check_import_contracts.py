# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — contracts for the imports inside the package
"""Hold the imports of the package to the contracts in ``tools/import_contracts.toml``.

import-linter reads every import statement, also one inside a function or for a type
checker, and compares the graph with the contracts. It looks for the package the way Python
does and would silently accept an installed copy. This check therefore puts the source tree
of the repository first and refuses a repository without the package.
"""

from __future__ import annotations

import sys
from pathlib import Path

from tools._repository import ROOT, run

CONTRACTS = "tools/import_contracts.toml"
PACKAGE = "src/rigor_foundry/__init__.py"
_PROGRAM = (
    "import sys; sys.path.insert(0, sys.argv.pop(1)); "
    "from importlinter.cli import lint_imports_command; lint_imports_command()"
)


def main(root: Path = ROOT) -> int:
    """Print the result of every contract.

    Parameters
    ----------
    root : Path
        The repository root.

    Returns
    -------
    int
        0 when every contract holds, 1 when one is broken or import-linter fails, and 2
        when the repository has no contracts or no package.
    """
    for needed in (CONTRACTS, PACKAGE):
        if not (root / needed).is_file():
            print(f"import contracts: {needed} is missing", file=sys.stderr)
            return 2
    completed = run(
        sys.executable,
        "-c",
        _PROGRAM,
        str(root / "src"),
        CONTRACTS,
        "--no-logo",
        "--no-cache",
        cwd=root,
    )
    print(completed.stdout.strip())
    print(completed.stderr, end="", file=sys.stderr)
    return 1 if completed.returncode else 0


if __name__ == "__main__":
    raise SystemExit(main())
