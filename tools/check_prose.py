# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — wording of the documentation
"""Check the wording of every Markdown page with the pinned Vale.

The one rule is ``.vale/styles/House/PlainLanguage.yml``: phrases that say nothing. Vale
reads the text of a page, so an example in code may hold them.

Vale also loads settings of the user and of a working directory, and a comment in a page
can switch a rule off. The check names its own settings, runs with a closed environment and
refuses such a comment.
"""

from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Final

from tools._repository import ROOT, RepositoryError
from tools.check_shell_and_containers import linter_report
from tools.check_text_formats import MARKDOWN_SUFFIXES, files_of
from tools.lint_executables import VALE, ExecutablePinError, default_path, verify_installed

_DIRECTIVE: Final = re.compile(r"<!--\s*vale\b", re.IGNORECASE)


def prose_reports(vale: Path, root: Path = ROOT) -> tuple[str, ...]:
    """Return every phrase to replace and every comment that switches a rule off.

    Parameters
    ----------
    vale : Path
        The Vale executable.
    root : Path, default=ROOT
        The repository.

    Returns
    -------
    tuple[str, ...]
        The reports; empty when every page is accepted. A repository without a page is
        reported, never passed unread.
    """
    pages = files_of(root, MARKDOWN_SUFFIXES)
    if not pages:
        return ("no Markdown page was found to check",)
    settings = f"--config={ROOT / '.vale.ini'}"
    reports = [linter_report([str(vale), "--no-global", settings, "--output=line", *pages], root)]
    reports += [
        f"{page}: a comment that switches Vale off is not accepted"
        for page in pages
        if _DIRECTIVE.search((root / page).read_text(encoding="utf-8"))
    ]
    return tuple(report for report in reports if report)


def main(argv: Sequence[str] | None = None) -> int:
    """Check the wording of the repository's pages.

    Parameters
    ----------
    argv : Sequence[str] | None, default=None
        ``[--vale PATH] [--root PATH]``; None reads the process arguments.

    Returns
    -------
    int
        0 when every page is accepted, 1 otherwise.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vale", type=Path, default=default_path(VALE))
    parser.add_argument("--root", type=Path, default=ROOT)
    arguments = parser.parse_args(argv)
    try:
        verify_installed(VALE, arguments.vale)
        reports = prose_reports(arguments.vale.absolute(), arguments.root)
    except (OSError, UnicodeError, ExecutablePinError, RepositoryError) as error:
        print(error, file=sys.stderr)
        return 1
    for report in reports:
        print(report, file=sys.stderr)
    if reports:
        return 1
    print("The wording of every Markdown page is accepted")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
