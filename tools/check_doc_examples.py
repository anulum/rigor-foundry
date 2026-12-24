# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — check of the documented Python examples
"""Run the Python examples of the pages and of the docstrings, or check their types.

The examples of one page are one program. It runs in a new Git repository that holds one
committed source file. A page may use values that only the calling application has; those are
declared with their types in ``tools/doc_examples.toml``. Such a page cannot run, so mypy
checks it: a name, an argument or an attribute that no longer exists is found all the same.
The examples in docstrings run through ``pytest --doctest-modules``.
"""

from __future__ import annotations

import argparse
import ast
import re
import subprocess
import sys
import tempfile
import textwrap
import tomllib
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final

from tools._repository import ROOT, RepositoryError
from tools.check_text_formats import MARKDOWN_SUFFIXES, files_of
from tools.command_limit import COMMAND_SECONDS

VALUES: Final = "tools/doc_examples.toml"
_FENCE: Final = re.compile(
    r"^(?P<indent> *)(?P<fence>`{3,}|~{3,}) *(?:py\w*)\b.*\n(?P<code>(?:.*\n)*?)(?P=indent)(?P=fence)$",
    re.MULTILINE,
)
_MODULE: Final = re.compile(r"\b([a-z_]\w*(?:\.[a-z_]\w*)*)\.[A-Za-z_]\w*")
_GIT: Final = ("git", "-c", "user.name=example", "-c", "user.email=example@example.invalid")


def program_of(page: str) -> str:
    """Return the examples of a page, each line at the number that it has in the page.

    Parameters
    ----------
    page : str
        The text of the page.

    Returns
    -------
    str
        One program; empty when the page has no Python example.
    """
    lines = [""] * (page.count("\n") + 1)
    for match in _FENCE.finditer(page):
        first = page.count("\n", 0, match.start("code"))
        code = textwrap.dedent(match["code"]).splitlines()
        lines[first : first + len(code)] = code
    return "\n".join(lines).rstrip() + "\n" if any(lines) else ""


def _declarations(values: Mapping[str, str]) -> str:
    """Return a module that declares the values and imports what their types name."""
    modules = sorted({name for kind in values.values() for name in _MODULE.findall(kind)})
    return "".join(
        [f"import {name}\n" for name in modules]
        + [f"{name}: {kind}\n" for name, kind in sorted(values.items())]
    )


def _unused(program: ast.Module, values: Mapping[str, str]) -> list[str]:
    """Return the declared values that the program does not read, or defines itself."""
    names = [node for node in ast.walk(program) if isinstance(node, ast.Name)]
    read = {node.id for node in names if isinstance(node.ctx, ast.Load)}
    made = {node.id for node in names if isinstance(node.ctx, ast.Store)}
    return sorted(set(values) - (read - made))


def _failure(arguments: list[str], cwd: Path, root: Path) -> str:
    """Run Python on the package of ``root``; return what it wrote, empty when it succeeds."""
    source = str(root / "src")
    done = subprocess.run(
        [sys.executable, *arguments],
        cwd=cwd,
        env={
            "HOME": str(cwd),
            "MYPYPATH": source,
            "PATH": "/usr/bin:/bin",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONPATH": source,
        },
        check=False,
        capture_output=True,
        text=True,
        timeout=COMMAND_SECONDS,
    )
    return "" if done.returncode == 0 else f"{done.stdout}{done.stderr}".strip()


def _run(page: str, program: str, place: Path, root: Path) -> list[str]:
    """Run the program of a page in a new repository with one committed source file."""
    (place / "src").mkdir(parents=True)
    (place / "src" / "example.py").write_text("from os import *\n", encoding="utf-8")
    for command in (
        ("init", "--quiet"),
        ("add", "."),
        ("-c", "commit.gpgsign=false", "commit", "--quiet", "--no-verify", "--message=a"),
    ):
        subprocess.run([*_GIT, *command], cwd=place, check=True, timeout=COMMAND_SECONDS)
    script = place.with_suffix(".py")
    script.write_text(program, encoding="utf-8")
    failure = _failure([str(script)], place, root)
    return [failure.replace(str(script), page)] if failure else []


def _check_types(pages: Mapping[str, str], place: Path, root: Path) -> list[str]:
    """Check the programs in ``place``, named by their module, with mypy."""
    options = ["--strict", "--config-file=", "--follow-imports=silent", "--no-error-summary"]
    found = _failure(["-m", "mypy", *options, *(f"{name}.py" for name in pages)], place, root)
    for name, page in pages.items():
        found = found.replace(f"{name}.py:", f"{page}:")
    return found.splitlines()


def page_reports(root: Path = ROOT) -> tuple[str, ...]:
    """Run or type-check the examples of every page.

    Parameters
    ----------
    root : Path, default=ROOT
        The repository.

    Returns
    -------
    tuple[str, ...]
        What is wrong; empty when every example holds.
    """
    texts = {
        page: program_of((root / page).read_text(encoding="utf-8"))
        for page in files_of(root, MARKDOWN_SUFFIXES)
    }
    programs = {page: text for page, text in sorted(texts.items()) if text}
    if not programs:
        return ("no page has a Python example",)
    values = tomllib.loads((root / VALUES).read_text(encoding="utf-8"))
    reports = [
        f"{VALUES}: {page} has no Python example" for page in values if page not in programs
    ]
    typed: dict[str, str] = {}
    with tempfile.TemporaryDirectory(prefix="rigor-examples-") as scratch:
        place = Path(scratch)
        for number, (page, program) in enumerate(programs.items()):
            try:
                tree = ast.parse(program)
            except SyntaxError as error:
                reports.append(f"{page}:{error.lineno}: {error.msg}")
                continue
            if page not in values:
                reports += _run(page, program, place / f"run_{number}", root)
                continue
            given = values[page]
            reports += [f"{VALUES}: {page} does not need {name}" for name in _unused(tree, given)]
            declared = _declarations(given)
            (place / f"values_{number}.py").write_text(declared, encoding="utf-8")
            program = f"from values_{number} import *{program}"
            (place / f"page_{number}.py").write_text(program, encoding="utf-8")
            typed[f"page_{number}"] = page
        if typed:
            reports += _check_types(typed, place, root)
    return tuple(reports)


def docstring_reports(root: Path = ROOT) -> tuple[str, ...]:
    """Run the examples in the docstrings of the package.

    Parameters
    ----------
    root : Path, default=ROOT
        The repository.

    Returns
    -------
    tuple[str, ...]
        The output of a failed run; empty when every example holds. A package without an
        example fails.
    """
    options = ["--config-file=/dev/null", "--rootdir=.", "-p", "no:cacheprovider", "-W", "error"]
    # Without a setting of its own this plugin warns, and no example is asynchronous.
    options += ["-p", "no:asyncio"]
    with tempfile.TemporaryDirectory(prefix="rigor-examples-") as scratch:
        command = ["-m", "pytest", "--doctest-modules", "--quiet", *options, str(root / "src")]
        failure = _failure(command, Path(scratch), root)
    return (failure,) if failure else ()


def main(argv: Sequence[str] | None = None) -> int:
    """Check every documented example.

    Parameters
    ----------
    argv : Sequence[str] | None, default=None
        The arguments; ``None`` reads the command line.

    Returns
    -------
    int
        Zero when every example holds; otherwise one.
    """
    parser = argparse.ArgumentParser(description="Check the documented Python examples.")
    parser.add_argument("--root", type=Path, default=ROOT)
    root = parser.parse_args(argv).root.resolve()
    try:
        reports = page_reports(root) + docstring_reports(root)
    except (OSError, ValueError, RepositoryError) as error:
        print(error, file=sys.stderr)
        return 1
    if reports:
        print("\n".join(reports), file=sys.stderr)
        return 1
    print("Every documented Python example holds")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
