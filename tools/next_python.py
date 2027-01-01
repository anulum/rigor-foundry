# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — comparison of two runs on two CPython versions
"""Compare the package's tests on the next CPython with the same tests on the present one.

A dependency often has no release for a CPython that is still a prerelease. Neither of the two
environments holds such a dependency, so a test that needs it ends in the same way in both.
Only a test that passes on the present version and not on the next one shows a difference.
"""

from __future__ import annotations

import argparse
import ast
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final
from xml.parsers import expat

ROOT: Final = Path(__file__).resolve().parents[1]
"""The repository. The lane starts this program before the package is installed."""

PACKAGE: Final = "rigor_foundry"
_NOT_PASSED: Final = frozenset({"error", "failure", "skipped"})


def _origins(path: Path) -> set[str]:
    """Return the first name of everything that a file imports by its full name."""
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_bytes(), str(path))):
        if isinstance(node, ast.Import):
            found.update(alias.name.partition(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            found.add(node.module.partition(".")[0])
    return found


def package_tests(root: Path = ROOT) -> list[str]:
    """Return the test files of the package, without those of the repository's own programs.

    Parameters
    ----------
    root : Path, default=ROOT
        The repository, with ``tests``.

    Returns
    -------
    list[str]
        The paths below the repository, sorted.
    """
    return [
        path.relative_to(root).as_posix()
        for path in sorted((root / "tests").glob("test_*.py"))
        if PACKAGE in (origins := _origins(path)) and "tools" not in origins
    ]


def outcomes(report: bytes) -> dict[str, bool]:
    """Return whether each test of a JUnit report passed.

    Parameters
    ----------
    report : bytes
        The JUnit document that pytest wrote.

    Returns
    -------
    dict[str, bool]
        The class and the name of a test, and whether it passed. A file that could not be
        imported stands there once, as a test that did not pass.

    Raises
    ------
    ValueError
        When the document declares a document type.
    expat.ExpatError
        When the document is not well-formed XML.
    """
    passed: dict[str, bool] = {}
    present = ""

    def _start(tag: str, attributes: dict[str, str]) -> None:
        """Keep each test, and mark it when the report names a fault or a skip inside it."""
        nonlocal present
        if tag == "testcase":
            present = f"{attributes.get('classname', '')}::{attributes.get('name', '')}"
            passed.setdefault(present, True)
        elif tag in _NOT_PASSED:
            passed[present] = False

    def _doctype(_name: str, _system: str | None, _public: str | None, _internal: bool) -> None:
        """Refuse document types before any declared entity is processed."""
        raise ValueError("JUnit document type refused")

    parser = expat.ParserCreate()
    parser.StartElementHandler = _start
    parser.StartDoctypeDeclHandler = _doctype
    parser.Parse(report, True)
    return passed


def only_on_the_present(present: Mapping[str, bool], following: Mapping[str, bool]) -> list[str]:
    """Return the tests that pass on the present version and not on the next one.

    Parameters
    ----------
    present : Mapping[str, bool]
        The outcomes on the present CPython.
    following : Mapping[str, bool]
        The outcomes on the next CPython. A test that is missing there did not pass.

    Returns
    -------
    list[str]
        The names of the tests, sorted.
    """
    return sorted(name for name, passed in present.items() if passed and not following.get(name))


def _run(folder: Path) -> dict[str, bool]:
    """Return the outcomes of all parts of a run."""
    parts = (outcomes(path.read_bytes()) for path in sorted(folder.glob("tests-*.xml")))
    return {name: passed for part in parts for name, passed in part.items()}


def main(argv: Sequence[str] | None = None) -> int:
    """Print the test files to run, or compare the reports of both runs.

    Parameters
    ----------
    argv : Sequence[str] | None
        ``tests``, or ``compare PRESENT NEXT`` with the folders of both runs, in which each
        part of a run has left a JUnit report ``tests-*.xml``.

    Returns
    -------
    int
        0 when every test that passes on the present version passes on the next one, 1 when
        one does not, and 2 when no test passed on both, because nothing was shown then.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("tests", help="print the test files of the package")
    compare = commands.add_parser("compare", help="compare the JUnit reports of two runs")
    compare.add_argument("present", type=Path)
    compare.add_argument("following", type=Path, metavar="next")
    args = parser.parse_args(argv)
    if args.command == "tests":
        print("\n".join(package_tests()))
        return 0
    present, following = map(_run, (args.present, args.following))
    both = sum(passed and following.get(name, False) for name, passed in present.items())
    different = only_on_the_present(present, following)
    print(f"{both} tests passed on both versions.")
    print(f"{sum(not passed for passed in present.values())} did not pass on the present one.")
    print(f"{len(different)} passed only on the present one.")
    print("".join(f"  {name}\n" for name in different), end="")
    if not both:
        print("no test passed on both versions, so nothing was shown", file=sys.stderr)
        return 2
    return 1 if different else 0


if __name__ == "__main__":
    raise SystemExit(main())
