# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — SPDX header guard
"""Require the seven-line identity header on comment-capable files.

Every file carries the Apache-2.0 header, except the hybrid modules that ``REUSE.toml``
annotates as AGPL-3.0-or-later by exact path; those carry the AGPL header instead.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

from tools._repository import ROOT, read_text, redacted_guard_exit_code, visible_files

SPDX_HEADER = "".join(("# SPDX-License-", "Identifier: Apache-2.0"))
HEADER_LINES = (
    SPDX_HEADER,
    "# Apache License 2.0; see LICENSE.",
    "# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.",
    "# © Code 2020–2026 Miroslav Šotek. All rights reserved.",
    "# ORCID: 0009-0009-3560-0851",
    "# Contact: www.anulum.li | protoscience@anulum.li",
)
AGPL_IDENTIFIER = "AGPL-3.0-or-later"
AGPL_HEADER_LINES = (
    "".join(("# SPDX-License-", "Identifier: ", AGPL_IDENTIFIER)),
    "# Commercial license available",
    *HEADER_LINES[2:],
)
HEADER_TITLE_PREFIX = "# RigorFoundry — "
COMMENT_SUFFIXES = {".cff", ".py", ".toml", ".yaml", ".yml"}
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


def header_errors(root: Path = ROOT) -> list[str]:
    """Return deterministic header failures for Git-visible files."""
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
        expected = AGPL_HEADER_LINES if hybrid else HEADER_LINES
        lines = tuple(text.splitlines()[: len(expected) + 1])
        common = lines[: len(expected)]
        title = lines[len(expected)] if len(lines) > len(expected) else ""
        if (
            common != expected
            or not title.startswith(HEADER_TITLE_PREFIX)
            or not title.removeprefix(HEADER_TITLE_PREFIX).strip()
        ):
            licence = AGPL_IDENTIFIER if hybrid else "Apache-2.0"
            errors.append(f"{path.as_posix()}: missing canonical {licence} header")
    return errors


def main() -> int:
    """Validate direct headers and return a process exit code."""
    return redacted_guard_exit_code("Header guard", header_errors)


if __name__ == "__main__":
    raise SystemExit(main())
