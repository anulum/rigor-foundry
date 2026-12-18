# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — pydoclint docstring consistency budget
"""Hold the package's pydoclint findings to the ceilings recorded per rule.

Ruff's pydocstyle rules already require a NumPy docstring on every public object.
pydoclint checks that each docstring agrees with its signature: the documented
arguments with their types and defaults, returns, yields, raised exceptions and
class attributes. This gate runs pydoclint's visitor in process over every module
of the package, with the options in ``[tool.pydoclint]``, and compares the number
of findings per rule with the ceilings in ``tools/docstring_budget.toml``.

A count above its ceiling fails. So does a count below it, until the ceiling is
lowered in the same change, and a rule with no findings left must lose its entry.
Ceilings therefore only fall.
"""

from __future__ import annotations

import ast
import re
import sys
import tomllib
from collections import Counter
from importlib import import_module
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUDGET = "tools/docstring_budget.toml"
PACKAGE = "src/rigor_foundry"
# The [tool.pydoclint] keys this gate applies, and the visitor argument each one sets.
OPTIONS = {
    "style": "style",
    "skip-checking-short-docstrings": "skipCheckingShortDocstrings",
    "check-arg-defaults": "checkArgDefaults",
}
_RULE = re.compile(r"DOC[0-9]+")


def visitor_arguments(pyproject: Path) -> dict[str, object]:
    """Return pydoclint's visitor arguments from ``[tool.pydoclint]``.

    Parameters
    ----------
    pyproject : Path
        The project's ``pyproject.toml``.

    Returns
    -------
    dict[str, object]
        The visitor's keyword arguments.

    Raises
    ------
    ValueError
        If the table is missing, does not set the NumPy style, or names an option
        this gate does not apply.
    """
    options = tomllib.loads(pyproject.read_text(encoding="utf-8")).get("tool", {}).get("pydoclint")
    if not isinstance(options, dict) or options.get("style") != "numpy":
        raise ValueError('[tool.pydoclint] must set style = "numpy"')
    unknown = sorted(set(options) - set(OPTIONS))
    if unknown:
        raise ValueError(f"[tool.pydoclint] sets options this gate does not apply: {unknown}")
    return {OPTIONS[key]: value for key, value in options.items()}


def read_ceilings(budget: Path) -> dict[str, int]:
    """Return the recorded ceilings.

    Parameters
    ----------
    budget : Path
        The budget file.

    Returns
    -------
    dict[str, int]
        The ceiling of each pydoclint rule.

    Raises
    ------
    ValueError
        Unless ``[ceilings]`` maps pydoclint rule codes to positive integers.
    """
    ceilings = tomllib.loads(budget.read_text(encoding="utf-8")).get("ceilings")
    if not isinstance(ceilings, dict) or not all(
        _RULE.fullmatch(code) and type(limit) is int and limit > 0
        for code, limit in ceilings.items()
    ):
        raise ValueError(f"{BUDGET} must map pydoclint rule codes to positive integers")
    return ceilings


def findings(package: Path, arguments: dict[str, object]) -> Counter[str]:
    """Count pydoclint's findings per rule over every module of the package.

    Parameters
    ----------
    package : Path
        The package directory.
    arguments : dict[str, object]
        pydoclint's visitor arguments.

    Returns
    -------
    Counter[str]
        The number of findings of each rule.
    """
    visitor_class = import_module("pydoclint.visitor").Visitor
    counts: Counter[str] = Counter()
    for path in sorted(package.rglob("*.py")):
        visitor = visitor_class(**arguments)
        visitor.visit(ast.parse(path.read_bytes(), filename=str(path)))
        counts.update(violation.fullErrorCode for violation in visitor.violations)
    return counts


def budget_errors(counts: Counter[str], ceilings: dict[str, int]) -> list[str]:
    """Return every way the counts depart from the recorded ceilings.

    Parameters
    ----------
    counts : Counter[str]
        The findings of each rule.
    ceilings : dict[str, int]
        The recorded ceiling of each rule.

    Returns
    -------
    list[str]
        One message per departing rule, in rule order; empty when the counts and
        the ceilings agree.
    """
    errors: list[str] = []
    for code in sorted(set(counts) | set(ceilings)):
        found = counts[code]
        ceiling = ceilings.get(code)
        if ceiling is None:
            errors.append(f"{code}: {found} findings and no recorded ceiling")
        elif found > ceiling:
            errors.append(f"{code}: {found} findings, above the ceiling of {ceiling}")
        elif found == 0:
            errors.append(f"{code}: no findings left; remove its ceiling")
        elif found < ceiling:
            errors.append(f"{code}: {found} findings, below the ceiling of {ceiling}; lower it")
    return errors


def main(root: Path = ROOT) -> int:
    """Check the package's findings against the recorded ceilings.

    Parameters
    ----------
    root : Path
        The repository root.

    Returns
    -------
    int
        0 when the counts equal the ceilings, 1 when they depart, and 2 when the
        configuration or the budget cannot be read.
    """
    try:
        arguments = visitor_arguments(root / "pyproject.toml")
        ceilings = read_ceilings(root / BUDGET)
    except (OSError, ValueError) as exc:
        print(f"docstring budget: {exc}", file=sys.stderr)
        return 2
    counts = findings(root / PACKAGE, arguments)
    errors = budget_errors(counts, ceilings)
    for error in errors:
        print(f"docstring budget: {error}", file=sys.stderr)
    if errors:
        return 1
    print(f"docstring budget: {sum(counts.values())} findings at {len(ceilings)} ceilings")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
