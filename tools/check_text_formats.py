# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — YAML, Markdown and TOML format check
"""Check the format of every YAML, Markdown and TOML file in the repository.

yamllint and PyMarkdown come from the hash-locked environment; Taplo is the executable
pinned in ``tools.lint_executables``. All three read this repository's own policy files
and nothing else: a settings file beside a checked file, an option variable or an inline
comment cannot lower the check.

The documentation site is built with Python-Markdown, which reads nested lists by other
rules than GitHub and PyMarkdown do. The pages of the site are held to both.
"""

from __future__ import annotations

import argparse
import difflib
import re
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Final

from tools._repository import ROOT, RepositoryError, run, visible_files
from tools.check_shell_and_containers import linter_report
from tools.lint_executables import TAPLO, ExecutablePinError, default_path, verify_installed

YAML_SUFFIXES: Final = frozenset({".yml", ".yaml", ".cff"})
MARKDOWN_SUFFIXES: Final = frozenset({".md"})
TOML_SUFFIXES: Final = frozenset({".toml"})
# These texts become a part of a page that has a title: the host supplies the one of a pull
# request, and CHANGELOG.md is the page of the change fragments, whose names start with "+".
UNTITLED: Final = (".github/pull_request_template.md", "changelog.d/+")
SITE_PAGES: Final = "docs/"
"""Where the pages of the documentation site are."""

_FENCE: Final = re.compile(r" *(`{3,}|~{3,})")
_ITEM: Final = re.compile(r" *(?:[-*+]|[0-9]+[.)]) ")
_LEVEL: Final = 4
_YAMLLINT_DIRECTIVE: Final = re.compile(r"#\s*yamllint\s+(?:disable|enable)")


def files_of(root: Path, suffixes: frozenset[str]) -> tuple[str, ...]:
    """Return the repository's files with one of the suffixes.

    Parameters
    ----------
    root : Path
        The repository.
    suffixes : frozenset[str]
        The accepted suffixes, in lower case.

    Returns
    -------
    tuple[str, ...]
        Relative paths; the case of a file's own suffix does not matter.
    """
    return tuple(
        path.as_posix()
        for path in visible_files(root)
        if path.suffix.lower() in suffixes and (root / path).is_file()
    )


def yaml_reports(root: Path, files: Sequence[str]) -> list[str]:
    """Return yamllint's report over the files, and every directive that would lower it.

    Parameters
    ----------
    root : Path
        The repository.
    files : Sequence[str]
        Relative paths.

    Returns
    -------
    list[str]
        The reports; an empty string for an accepted input.
    """
    policy = f"--config-file={ROOT / '.yamllint.yaml'}"
    command = [sys.executable, "-I", "-m", "yamllint", "--strict", "--format=parsable", policy]
    reports = [linter_report([*command, "--", *files], root)]
    for name in files:
        if _YAMLLINT_DIRECTIVE.search((root / name).read_text(encoding="utf-8")):
            reports.append(f"{name}: an inline yamllint directive is not accepted")
    return reports


def markdown_reports(root: Path, files: Sequence[str]) -> list[str]:
    """Return PyMarkdown's reports over the files, and every file that it does not read.

    PyMarkdown also loads settings from its working directory, so it runs in an empty one
    with absolute paths. It skips a suffix that is not exactly ``.md`` and says nothing
    when another file is readable, so it first lists what it reads.

    Parameters
    ----------
    root : Path
        The repository.
    files : Sequence[str]
        Relative paths.

    Returns
    -------
    list[str]
        The reports, with relative paths; an empty string for an accepted input.
    """
    place = root.resolve()
    command = [sys.executable, "-I", "-m", "pymarkdown", "--strict-config"]
    command.append(f"--config={ROOT / '.pymarkdown.yaml'}")
    given = {name: str(place / name) for name in files}
    with tempfile.TemporaryDirectory(prefix="rigor-markdown-") as directory:
        listing = run(*command, "scan", "--list-files", *given.values(), cwd=Path(directory))
        read = {name: path for name, path in given.items() if path in listing.stdout.splitlines()}
        reports = [listing.stderr.strip()] if listing.returncode != 0 else []
        reports += [
            f"{name}: PyMarkdown does not read this file; its suffix must be .md"
            for name in files
            if name not in read
        ]
        site = [path for name, path in read.items() if name.startswith(SITE_PAGES)]
        untitled = [path for name, path in read.items() if name.startswith(UNTITLED)]
        others = [path for path in read.values() if path not in {*site, *untitled}]
        for options, paths in (
            (["scan"], others),
            (["--disable-rules=md041", "scan"], untitled),
            ([f"--set=plugins.md007.indent=$#{_LEVEL}", "scan"], site),
        ):
            if paths:
                report = linter_report([*command, *options, *paths], Path(directory))
                reports.append(report.replace(f"{place}/", ""))
    return reports


def nesting_reports(name: str, text: str) -> list[str]:
    """Return every place where the documentation site breaks a nested list.

    Python-Markdown puts a block into a list item only with four spaces for each level.
    It reads a fence only at the start of a line. A block ends at an empty line alone, so
    an item becomes a part of a paragraph or a deeper block directly before it.

    Parameters
    ----------
    name : str
        The page's relative path.
    text : str
        Its text.

    Returns
    -------
    list[str]
        One report for each line that the site would show in another place.
    """
    reports = []
    fence = ""
    block: int | None = None
    listed = False
    for number, line in enumerate(text.splitlines(), 1):
        content = line.strip()
        opened = _FENCE.match(line)
        if fence:
            if content.startswith(fence) and not content.strip(fence[0]):
                fence, block = "", None
            continue
        if not content:
            block = None
            continue
        indent = len(line) - len(line.lstrip(" "))
        item = _ITEM.match(line)
        if opened:
            fence = opened[1]
            if indent:
                reports.append(f"{name}:{number}: the site reads no fence inside a list")
        elif indent % _LEVEL and (block is None or item):
            reports.append(f"{name}:{number}: the site needs {_LEVEL} spaces for each list level")
        elif item and block is not None and (indent < block or not listed):
            reports.append(f"{name}:{number}: the site needs an empty line before this item")
        if block is None:
            block, listed = indent, item is not None
    return reports


def toml_reports(root: Path, files: Sequence[str], taplo: Path) -> list[str]:
    """Return how each file differs from Taplo's own formatting of it.

    Taplo treats a path argument as a glob, so it reads each file from standard input.
    ``--config`` wins over ``TAPLO_CONFIG``. Taplo can exit before it has written its
    messages, so its output is compared with the file: lost output is a finding, never
    a pass. The comparison is of bytes, because line ends are part of the format; the
    report shows a carriage return as an escape sequence.

    Parameters
    ----------
    root : Path
        The repository.
    files : Sequence[str]
        Relative paths.
    taplo : Path
        The Taplo executable.

    Returns
    -------
    list[str]
        One report for each file that is not TOML or is formatted differently.
    """
    command = [str(taplo), "fmt", "--colors=never", f"--config={ROOT / '.taplo.toml'}"]
    reports = []
    for name in files:
        content = (root / name).read_bytes()
        text = content.decode("utf-8")
        with tempfile.TemporaryDirectory(prefix="rigor-toml-") as directory:
            copy = Path(directory) / "checked.toml"
            copy.write_bytes(content)
            completed = run(*command, str(copy), cwd=copy.parent)
            formatted = copy.read_bytes()
        if completed.returncode != 0:
            reports.append(f"{name}: Taplo cannot read the file as TOML")
        elif formatted != content:
            before, after = (
                side.replace("\r", "\\r").split("\n") for side in (text, formatted.decode("utf-8"))
            )
            difference = difflib.unified_diff(before, after, name, "accepted", lineterm="")
            header = f"{name}: Taplo formats this file differently"
            reports.append("\n".join((header, *difference)))
    return reports


def format_reports(taplo: Path, root: Path = ROOT) -> tuple[str, ...]:
    """Return every report over the repository.

    Parameters
    ----------
    taplo : Path
        The Taplo executable.
    root : Path
        The repository.

    Returns
    -------
    tuple[str, ...]
        The reports; empty when every file is accepted. A repository without a file of
        one kind is reported, never passed unread.
    """
    yaml_files = files_of(root, YAML_SUFFIXES)
    pages = files_of(root, MARKDOWN_SUFFIXES)
    toml_files = files_of(root, TOML_SUFFIXES)
    if not yaml_files or not pages or not toml_files:
        return ("no YAML, no Markdown or no TOML file was found to check",)
    reports = [
        *yaml_reports(root, yaml_files),
        *markdown_reports(root, pages),
        *toml_reports(root, toml_files, taplo),
    ]
    for page in pages:
        if page.startswith(SITE_PAGES):
            reports += nesting_reports(page, (root / page).read_text(encoding="utf-8"))
    return tuple(report for report in reports if report)


def main(argv: Sequence[str] | None = None) -> int:
    """Check the repository's text formats.

    Parameters
    ----------
    argv : Sequence[str] | None
        ``[--taplo PATH] [--root PATH]``; None reads the process arguments.

    Returns
    -------
    int
        0 when every file is accepted, 1 otherwise.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--taplo", type=Path, default=default_path(TAPLO))
    parser.add_argument("--root", type=Path, default=ROOT)
    arguments = parser.parse_args(argv)
    try:
        verify_installed(TAPLO, arguments.taplo)
        reports = format_reports(arguments.taplo.absolute(), arguments.root)
    except (OSError, UnicodeError, ExecutablePinError, RepositoryError) as error:
        print(error, file=sys.stderr)
        return 1
    for report in reports:
        print(report, file=sys.stderr)
    if reports:
        return 1
    print("Every YAML, Markdown and TOML file is accepted")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
