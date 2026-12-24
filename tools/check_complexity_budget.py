# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — cyclomatic complexity budget
"""Hold every function to the complexity limit or to its own recorded ceiling.

Ruff's rule C901 measures the cyclomatic complexity of each function. The limit is
``max-complexity`` in ``[tool.ruff.lint.mccabe]``. A function above the limit needs
a ceiling in ``tools/complexity_budget.toml``, recorded under its file and its
qualified name. Suppression comments, per-file exceptions and the configuration of a
subfolder do not count here.

A complexity above its ceiling fails. So does one below it, until the ceiling is
lowered in the same change, and a function that reaches the limit must lose its
entry. The record is also compared with the one in a base commit: a change can
neither raise the limit or a ceiling nor add a ceiling. Ceilings therefore only
fall, and a new, renamed or moved function stays within the limit.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from collections.abc import Sequence
from pathlib import Path

from tools._repository import ROOT, run
from tools.budget_record import Definition, definition_names, text_at

CONFIGURATION = "pyproject.toml"
BUDGET = "tools/complexity_budget.toml"
RULE = "C901"
TREES = ("src", "tools", "tests", "fuzz", "benchmarks")
_MEASURED = re.compile(r"is too complex \((\d+) > \d+\)")


def read_limit(configuration: str) -> int:
    """Return the complexity limit of the project.

    Parameters
    ----------
    configuration : str
        The text of the project's ``pyproject.toml``.

    Returns
    -------
    int
        The highest complexity a function may have without a ceiling.

    Raises
    ------
    ValueError
        Unless ``[tool.ruff.lint.mccabe]`` sets a positive ``max-complexity``.
    """
    limit: object = tomllib.loads(configuration)
    for key in ("tool", "ruff", "lint", "mccabe", "max-complexity"):
        limit = limit.get(key) if isinstance(limit, dict) else None
    if type(limit) is not int or limit < 1:
        raise ValueError("[tool.ruff.lint.mccabe] must set max-complexity to a positive integer")
    return limit


def read_ceilings(budget: str, limit: int) -> dict[Definition, int]:
    """Return the recorded ceilings.

    Parameters
    ----------
    budget : str
        The text of the budget file.
    limit : int
        The project's complexity limit.

    Returns
    -------
    dict[Definition, int]
        The ceiling of each recorded function.

    Raises
    ------
    ValueError
        Unless ``[ceilings]`` maps files to tables of functions, each with an integer
        above the limit.
    """
    files = tomllib.loads(budget).get("ceilings")
    if not isinstance(files, dict) or not all(isinstance(table, dict) for table in files.values()):
        raise ValueError(f"{BUDGET} must map each file to a table of its functions")
    ceilings = {(path, name): value for path in files for name, value in files[path].items()}
    for (path, name), ceiling in ceilings.items():
        if type(ceiling) is not int or ceiling <= limit:
            raise ValueError(f"{BUDGET}: {path} {name} needs an integer above {limit}")
    return ceilings


def measured(root: Path) -> dict[Definition, int]:
    """Return the complexity of every function above the limit.

    Parameters
    ----------
    root : Path
        The repository root, whose ``pyproject.toml`` sets the limit.

    Returns
    -------
    dict[Definition, int]
        The complexity of each function that Ruff reports.

    Raises
    ------
    ValueError
        If Ruff fails or cannot parse a file.
    """
    completed = run(
        *(sys.executable, "-m", "ruff", "check", "--no-cache", "--ignore-noqa"),
        *("--config", CONFIGURATION, "--config", "lint.per-file-ignores={}"),
        *("--select", RULE, "--output-format", "json", "--"),
        *TREES,
        cwd=root,
    )
    if completed.returncode not in (0, 1):
        raise ValueError(f"Ruff failed: {completed.stderr.strip()}")
    found: dict[Definition, int] = {}
    for finding in json.loads(completed.stdout):
        path = Path(finding["filename"])
        relative = path.relative_to(root.resolve()).as_posix()
        value = _MEASURED.search(finding["message"])
        if value is None:
            raise ValueError(f"{relative}: {finding['message']}")
        function = (relative, definition_names(path.read_bytes())[finding["location"]["row"]])
        found[function] = int(value[1])
    return found


def budget_errors(
    found: dict[Definition, int], ceilings: dict[Definition, int], limit: int
) -> list[str]:
    """Return every way the functions depart from the limit and the ceilings.

    Parameters
    ----------
    found : dict[Definition, int]
        The complexity of each function above the limit.
    ceilings : dict[Definition, int]
        The recorded ceiling of each function.
    limit : int
        The project's complexity limit.

    Returns
    -------
    list[str]
        One message per departing function, in order of file and name; empty when the
        functions and the ceilings agree.
    """
    errors: list[str] = []
    for function in sorted(set(found) | set(ceilings)):
        name = " ".join(function)
        value = found.get(function)
        ceiling = ceilings.get(function)
        if value is None:
            errors.append(f"{name}: not above {limit} any more; remove its ceiling")
        elif ceiling is None:
            errors.append(f"{name}: complexity {value}, above the limit of {limit}")
        elif value > ceiling:
            errors.append(f"{name}: complexity {value}, above its ceiling of {ceiling}")
        elif value < ceiling:
            errors.append(f"{name}: complexity {value}, below its ceiling of {ceiling}; lower it")
    return errors


def record_errors(root: Path, base: str, limit: int, ceilings: dict[Definition, int]) -> list[str]:
    """Return every way the record allows more than the record of a base commit.

    A lower limit may bring new ceilings for functions that the old limit allowed.

    Parameters
    ----------
    root : Path
        The repository root.
    base : str
        The commit whose record is trusted.
    limit : int
        The project's complexity limit.
    ceilings : dict[Definition, int]
        The recorded ceiling of each function.

    Returns
    -------
    list[str]
        One message per raised limit, raised ceiling or added ceiling; empty when
        nothing rose, or when the base commit holds no record yet.
    """
    budget = text_at(root, base, BUDGET)
    if budget is None:
        return []
    trusted_limit = read_limit(text_at(root, base, CONFIGURATION) or "")
    trusted = read_ceilings(budget, trusted_limit)
    errors: list[str] = []
    if limit > trusted_limit:
        errors.append(f"the limit of {limit} is above the limit of {trusted_limit} in {base}")
    for function, ceiling in sorted(ceilings.items()):
        allowed = trusted.get(function, trusted_limit)
        if ceiling > allowed:
            name = " ".join(function)
            errors.append(f"{name}: the ceiling of {ceiling} is above {allowed} in {base}")
    return errors


def main(arguments: Sequence[str] = (), root: Path = ROOT) -> int:
    """Check every function and the record against the limit, the ceilings and the base.

    Parameters
    ----------
    arguments : Sequence[str]
        The command line, which may name the base commit with ``--base``.
    root : Path
        The repository root.

    Returns
    -------
    int
        0 when every function agrees, 1 when one departs or the record allows more than
        the base, and 2 when the configuration, the budget, the base or a source file
        cannot be read.
    """
    parser = argparse.ArgumentParser(
        prog="check_complexity_budget", description="Check the complexity budget."
    )
    parser.add_argument("--base", default="HEAD", help="commit whose record must not be exceeded")
    base = parser.parse_args(arguments).base
    try:
        limit = read_limit((root / CONFIGURATION).read_text(encoding="utf-8"))
        ceilings = read_ceilings((root / BUDGET).read_text(encoding="utf-8"), limit)
        errors = record_errors(root, base, limit, ceilings)
        errors += budget_errors(measured(root), ceilings, limit)
    except (OSError, ValueError) as exc:
        print(f"complexity budget: {exc}", file=sys.stderr)
        return 2
    for error in errors:
        print(f"complexity budget: {error}", file=sys.stderr)
    if errors:
        return 1
    print(f"complexity budget: limit {limit}, {len(ceilings)} functions at their ceilings")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
