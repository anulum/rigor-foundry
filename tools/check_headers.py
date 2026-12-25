# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — SPDX header guard
"""Require the seven-line identity header on comment-capable files, and its years on all.

Every file carries the Apache-2.0 header, except the hybrid modules that ``REUSE.toml``
annotates as AGPL-3.0-or-later by exact path; those carry the AGPL header instead.

Both copyright lines end in the same year. A file that differs from the last commit ends
in the current UTC year. Every other file keeps its year, from 2026 on, so nothing is
rewritten only because a year has passed. The years are read in every text file whose
first lines state them, pages and ``.license`` files included.
"""

from __future__ import annotations

import re
import tomllib
from datetime import UTC, datetime
from pathlib import Path

from rigor_foundry.standards_headers import check_years, year_lines
from tools._repository import (
    ROOT,
    RepositoryError,
    read_text,
    redacted_guard_exit_code,
    run,
    visible_files,
)

SPDX_HEADER = "".join(("# SPDX-License-", "Identifier: Apache-2.0"))
YEAR = "{year}"
"""Where the end year stands in a header line."""
HEADER_LINES = (
    SPDX_HEADER,
    "# Apache License 2.0; see LICENSE.",
    f"# © Concepts 1996–{YEAR} Miroslav Šotek. All rights reserved.",
    f"# © Code 2020–{YEAR} Miroslav Šotek. All rights reserved.",
    "# ORCID: 0009-0009-3560-0851",
    "# Contact: www.anulum.li | protoscience@anulum.li",
)
AGPL_IDENTIFIER = "AGPL-3.0-or-later"
AGPL_HEADER_LINES = (
    "".join(("# SPDX-License-", "Identifier: ", AGPL_IDENTIFIER)),
    "# Commercial license available",
    *HEADER_LINES[2:],
)
_END_YEAR = re.compile(r"(© (?:Concepts 1996|Code 2020)–)[0-9]{4}")
HEADER_TITLE_PREFIX = "# RigorFoundry — "
COMMENT_SUFFIXES = {".cff", ".lean", ".py", ".toml", ".yaml", ".yml"}
COMMENT_MARKERS = {".lean": "--"}
"""The start of a comment line where it is not ``#``."""
COMMENT_NAMES = {
    ".dockerignore",
    ".editorconfig",
    ".gitattributes",
    ".gitignore",
    "Dockerfile",
    "Makefile",
    "requirements-dev.txt",
    "requirements.txt",
}


def needs_header(path: Path) -> bool:
    """Return whether ``path`` supports and requires the direct header."""
    return path.suffix in COMMENT_SUFFIXES or path.name in COMMENT_NAMES


def agpl_paths(root: Path = ROOT) -> tuple[frozenset[str], list[str]]:
    """Return the exact paths ``REUSE.toml`` annotates as AGPL-3.0-or-later.

    Parameters
    ----------
    root : Path
        Repository root holding ``REUSE.toml``.

    Returns
    -------
    tuple[frozenset[str], list[str]]
        The declared paths, and a finding for every glob in an AGPL annotation: a
        pattern would relicense later files beside the declared ones.
    """
    reuse = root / "REUSE.toml"
    if not reuse.is_file():
        return frozenset(), []
    with reuse.open("rb") as stream:
        annotations = tomllib.load(stream).get("annotations", [])
    paths: set[str] = set()
    errors: list[str] = []
    for annotation in annotations:
        if annotation.get("SPDX-License-Identifier") != AGPL_IDENTIFIER:
            continue
        declared = annotation.get("path", [])
        for path in [declared] if isinstance(declared, str) else declared:
            if any(character in path for character in "*?["):
                errors.append(f"REUSE.toml: AGPL annotation must list exact paths, not {path!r}")
            else:
                paths.add(path)
    return frozenset(paths), errors


def header_lines(year: int, *, agpl: bool = False) -> tuple[str, ...]:
    """Return the header of a source file above its title line.

    Parameters
    ----------
    year : int
        The end year of both copyright lines.
    agpl : bool
        Whether ``REUSE.toml`` declares the file as AGPL-3.0-or-later.

    Returns
    -------
    tuple[str, ...]
        The six lines.
    """
    lines = AGPL_HEADER_LINES if agpl else HEADER_LINES
    return tuple(line.replace(YEAR, str(year)) for line in lines)


def uncommitted_files(root: Path = ROOT) -> frozenset[Path]:
    """Return the paths that differ from the last commit.

    Parameters
    ----------
    root : Path
        The Git worktree to read.

    Returns
    -------
    frozenset[Path]
        Added, changed, moved, deleted and untracked paths; every path before the first
        commit.

    Raises
    ------
    RepositoryError
        When Git cannot compare the worktree with the last commit.
    """
    result = run(
        "git", "status", "--porcelain", "-z", "--untracked-files=all", "--no-renames", cwd=root
    )
    if result.returncode != 0:
        raise RepositoryError(result.stderr.strip() or "Git status failed")
    return frozenset(Path(entry[3:]) for entry in result.stdout.split("\0") if entry)


def year_errors(root: Path, year: int) -> list[str]:
    """Return the wrong header years of the Git-visible files.

    Parameters
    ----------
    root : Path
        The Git worktree to read.
    year : int
        The current UTC year.

    Returns
    -------
    list[str]
        One entry for each wrong line, by path. A ``.license`` file counts as changed
        together with the file that it describes.
    """
    changed = uncommitted_files(root)
    errors: list[str] = []
    for path in visible_files(root):
        text = None if (root / path).is_symlink() else read_text(path, root)
        lines = year_lines(enumerate((text or "").splitlines(), start=1))
        if lines:
            described = path.with_suffix("") if path.suffix == ".license" else path
            errors.extend(
                f"{path.as_posix()}: {detail}"
                for _code, detail in check_years(
                    lines, changed=bool({path, described} & changed), year=year
                )
            )
    return errors


def header_errors(root: Path = ROOT, now: datetime | None = None) -> list[str]:
    """Return deterministic header failures for Git-visible files.

    Parameters
    ----------
    root : Path
        The Git worktree to read.
    now : datetime | None
        The timezone-aware instant that gives the current year; the clock when absent.

    Returns
    -------
    list[str]
        Every missing or wrong header, then every wrong year.
    """
    agpl, errors = agpl_paths(root)
    visible = visible_files(root)
    tracked = {path.as_posix() for path in visible}
    errors.extend(
        f"REUSE.toml: AGPL annotation lists {path!r}, which is not a repository file"
        for path in sorted(agpl - tracked)
    )
    for path in visible:
        if not needs_header(path):
            continue
        text = read_text(path, root)
        if text is None:
            errors.append(f"{path.as_posix()}: expected text header")
            continue
        hybrid = path.as_posix() in agpl
        marker = COMMENT_MARKERS.get(path.suffix, "#")
        header = AGPL_HEADER_LINES if hybrid else HEADER_LINES
        expected = tuple(marker + line.removeprefix("#") for line in header)
        title_prefix = marker + HEADER_TITLE_PREFIX.removeprefix("#")
        lines = tuple(text.splitlines()[: len(expected) + 1])
        common = tuple(_END_YEAR.sub(rf"\1{YEAR}", line) for line in lines[: len(expected)])
        title = lines[len(expected)] if len(lines) > len(expected) else ""
        if (
            common != expected
            or not title.startswith(title_prefix)
            or not title.removeprefix(title_prefix).strip()
        ):
            licence = AGPL_IDENTIFIER if hybrid else "Apache-2.0"
            errors.append(f"{path.as_posix()}: missing canonical {licence} header")
    return errors + year_errors(root, (now or datetime.now(UTC)).astimezone(UTC).year)


def main() -> int:
    """Validate direct headers and return a process exit code."""
    return redacted_guard_exit_code("Header guard", header_errors)


if __name__ == "__main__":
    raise SystemExit(main())
