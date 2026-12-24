# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — pydoclint docstring consistency budget
"""Hold the package's pydoclint findings to the ones recorded for each definition.

Ruff's pydocstyle rules already require a NumPy docstring on every public object.
pydoclint checks that each docstring agrees with its signature: the documented
arguments with their types and defaults, returns, yields, raised exceptions and
class attributes. This gate runs pydoclint's visitor in process over every module
of the package, with the options in ``[tool.pydoclint]``, and compares the rules
that each class or function breaks with ``tools/docstring_budget.toml``.

A finding that is not recorded fails. So does a recorded one that is gone, until its
entry is removed in the same change. The record is also compared with the one in a base
commit: a change cannot add to it, nor can it loosen the options. The record therefore
only shrinks, and a new, renamed or moved definition agrees with its signature.
"""

from __future__ import annotations

import argparse
import ast
import re
import sys
import tomllib
from collections import Counter
from collections.abc import Sequence
from importlib import import_module
from pathlib import Path

from tools._repository import ROOT
from tools.budget_record import Definition, definition_names, text_at

CONFIGURATION = "pyproject.toml"
BUDGET = "tools/docstring_budget.toml"
PACKAGE = "src/rigor_foundry"
OPTIONS = {
    "style": "numpy",
    "skip-checking-short-docstrings": True,
    "check-arg-defaults": True,
}
"""What ``[tool.pydoclint]`` has to say, so that every run of the tool agrees with the gate."""

_RULE = re.compile(r"DOC[0-9]+")


def require_options(configuration: str) -> None:
    """Refuse a configuration that pydoclint reads otherwise than this gate.

    Parameters
    ----------
    configuration : str
        The text of the project's ``pyproject.toml``.

    Raises
    ------
    ValueError
        Unless ``[tool.pydoclint]`` sets exactly the options of the gate.
    """
    if tomllib.loads(configuration).get("tool", {}).get("pydoclint") != OPTIONS:
        raise ValueError(f"[tool.pydoclint] must set exactly {OPTIONS}")


def read_record(files: object) -> dict[Definition, Counter[str]]:
    """Return the recorded findings.

    Parameters
    ----------
    files : object
        The value of ``findings`` in the budget file.

    Returns
    -------
    dict[Definition, Counter[str]]
        The rules that each recorded definition breaks.

    Raises
    ------
    ValueError
        Unless it maps files to tables of definitions, each with a list of rule codes.
    """
    if not isinstance(files, dict) or not all(isinstance(table, dict) for table in files.values()):
        raise ValueError(f"{BUDGET} must map each file to a table of its definitions")
    record: dict[Definition, Counter[str]] = {}
    for path, table in files.items():
        for name, codes in table.items():
            if (
                not isinstance(codes, list)
                or not codes
                or not all(isinstance(code, str) and _RULE.fullmatch(code) for code in codes)
            ):
                raise ValueError(f"{BUDGET}: {path} {name} needs a list of pydoclint rule codes")
            record[path, name] = Counter(codes)
    return record


def findings(root: Path) -> dict[Definition, Counter[str]]:
    """Return the rules that each definition of the package breaks.

    Parameters
    ----------
    root : Path
        The repository root.

    Returns
    -------
    dict[Definition, Counter[str]]
        The number of findings of each rule, for each definition that has one.
    """
    visitor_class = import_module("pydoclint.visitor").Visitor
    found: dict[Definition, Counter[str]] = {}
    for path in sorted((root / PACKAGE).rglob("*.py")):
        source = path.read_bytes()
        visitor = visitor_class(
            style="numpy", skipCheckingShortDocstrings=True, checkArgDefaults=True
        )
        visitor.visit(ast.parse(source))
        names = definition_names(source) if visitor.violations else {}
        for violation in visitor.violations:
            definition = (path.relative_to(root).as_posix(), names[violation.line])
            found.setdefault(definition, Counter())[violation.fullErrorCode] += 1
    return found


def departures(
    actual: dict[Definition, Counter[str]], allowed: dict[Definition, Counter[str]], verdict: str
) -> list[str]:
    """Return what the first findings hold beyond the second.

    Parameters
    ----------
    actual : dict[Definition, Counter[str]]
        The findings to judge.
    allowed : dict[Definition, Counter[str]]
        The findings to compare them with.
    verdict : str
        What a message says before the rules.

    Returns
    -------
    list[str]
        One message per definition with a further finding, in order of file and name.
    """
    messages: list[str] = []
    for definition in sorted(actual):
        further = actual[definition] - allowed.get(definition, Counter())
        if further:
            rules = ", ".join(sorted(further.elements()))
            messages.append(f"{' '.join(definition)}: {verdict}: {rules}")
    return messages


def record_errors(root: Path, base: str, record: dict[Definition, Counter[str]]) -> list[str]:
    """Return every finding that the record of a base commit does not hold.

    Parameters
    ----------
    root : Path
        The repository root.
    base : str
        The commit whose record is trusted.
    record : dict[Definition, Counter[str]]
        The recorded findings.

    Returns
    -------
    list[str]
        One message per definition; empty when nothing was added, or when the base commit
        does not record single findings yet.
    """
    trusted = tomllib.loads(text_at(root, base, BUDGET) or "").get("findings")
    if trusted is None:
        return []
    return departures(record, read_record(trusted), f"added to the record of {base}")


def main(arguments: Sequence[str] = (), root: Path = ROOT) -> int:
    """Check the package's findings against the record, and the record against the base.

    Parameters
    ----------
    arguments : Sequence[str]
        The command line, which may name the base commit with ``--base``.
    root : Path
        The repository root.

    Returns
    -------
    int
        0 when the findings equal the record, 1 when they depart or the record allows more
        than the base, and 2 when the configuration, the record, the base or a module
        cannot be read.
    """
    parser = argparse.ArgumentParser(
        prog="check_docstring_budget", description="Check the docstring budget."
    )
    parser.add_argument("--base", default="HEAD", help="commit whose record must not be exceeded")
    base = parser.parse_args(arguments).base
    try:
        require_options((root / CONFIGURATION).read_text(encoding="utf-8"))
        record = read_record(
            tomllib.loads((root / BUDGET).read_text(encoding="utf-8")).get("findings")
        )
        errors = record_errors(root, base, record)
        found = findings(root)
    except (OSError, ValueError, SyntaxError) as exc:
        print(f"docstring budget: {exc}", file=sys.stderr)
        return 2
    errors += departures(found, record, "not recorded, repair the docstring")
    errors += departures(record, found, "repaired, remove from the record")
    for error in errors:
        print(f"docstring budget: {error}", file=sys.stderr)
    if errors:
        return 1
    total = sum(rules.total() for rules in found.values())
    print(f"docstring budget: {total} findings in {len(found)} definitions, all recorded")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
