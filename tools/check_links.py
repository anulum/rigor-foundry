# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — links of the documentation
"""Check the links of every Markdown page with the pinned Lychee.

Without an option nothing leaves the machine. A link to a file of the repository needs the
file, and its heading where the link names one. A link to this repository on GitHub's
``main`` is read as the file of the checkout, because the published branch can be older.

``--online`` also asks the addresses of other sites. It does not compare their headings:
many sites build their pages in the browser. A site that refuses programs answers 403 or
429, which says that the address is there.

Lychee also reads a ``lychee.toml`` and a ``.lycheeignore`` of its working directory, so it
runs in an empty one and with a closed environment: nothing in the repository can lower the
check. It skips a page whose name reads as a pattern and only warns, so each warning is a
finding. A line that begins with ``Hint:`` is none: Lychee advises there, for example to write
the address to which another one leads.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Final

from tools._repository import ROOT, RepositoryError, visible_files
from tools.command_limit import COMMAND_SECONDS
from tools.lint_executables import LYCHEE, ExecutablePinError, default_path, verify_installed

_PUBLISHED: Final = (
    r"https://(?:github\.com/anulum/rigor-foundry/(?:blob|tree)"
    r"|raw\.githubusercontent\.com/anulum/rigor-foundry)/main/"
)
_LOCAL: Final = ("--offline", "--include-fragments=full")
_ONLINE: Final = (
    "--include-fragments=none",
    "--accept=200..=299,403,429",
    "--timeout=30",
    "--max-retries=3",
    "--retry-wait-time=5",
    "--max-concurrency=8",
)
_ENVIRONMENT: Final = {"LC_ALL": "C.UTF-8", "PATH": "/usr/bin:/bin"}
_ANSWERED: Final = (0, 2)
"""Lychee's exit codes after it has read its input: every link holds, or some do not."""


def link_reports(lychee: Path, root: Path = ROOT, *, online: bool = False) -> tuple[str, ...]:
    """Return every link that does not hold.

    Parameters
    ----------
    lychee : Path
        The Lychee executable.
    root : Path, default=ROOT
        The repository.
    online : bool, default=False
        Whether the addresses of other sites are asked too.

    Returns
    -------
    tuple[str, ...]
        One report for each such link, with its page and place; empty when all hold. A
        repository without a page is reported, and so is a page that Lychee did not read.
    """
    place = root.resolve()
    pages = [
        path.as_posix()
        for path in visible_files(root)
        if path.suffix.lower() == ".md" and (root / path).is_file()
    ]
    if not pages:
        return ("no Markdown page was found to check",)
    command = [str(lychee), "--no-progress", "--format=json", f"--root-dir={place}"]
    command += [f"--remap={_PUBLISHED} {place.as_uri()}/", "--files-from=-"]
    with tempfile.TemporaryDirectory(prefix="rigor-links-") as directory:
        completed = subprocess.run(
            [*command, *(_ONLINE if online else _LOCAL)],
            input="".join(f"{place / page}\n" for page in pages),
            cwd=directory,
            env=_ENVIRONMENT,
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=COMMAND_SECONDS,
        )
    told = completed.stderr.replace(f"{place}/", "").splitlines()
    warnings = "\n".join(line for line in told if not line.startswith("Hint: ")).strip()
    if completed.returncode not in _ANSWERED or warnings:
        return (f"Lychee did not read every page: {warnings}",)
    answer = json.loads(completed.stdout)
    return tuple(
        f"{Path(page).relative_to(place).as_posix()}"
        f":{link['span']['line']}:{link['span']['column']}: "
        f"{link['url'].replace(f'{place.as_uri()}/', '')}: {link['status']['text']}"
        for page, links in (*answer["error_map"].items(), *answer["timeout_map"].items())
        for link in links
    )


def main(argv: Sequence[str] | None = None) -> int:
    """Check the links of the repository's pages.

    Parameters
    ----------
    argv : Sequence[str] | None, default=None
        ``[--online] [--lychee PATH] [--root PATH]``; None reads the process arguments.

    Returns
    -------
    int
        0 when every link holds, 1 otherwise.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--online", action="store_true")
    parser.add_argument("--lychee", type=Path, default=default_path(LYCHEE))
    parser.add_argument("--root", type=Path, default=ROOT)
    arguments = parser.parse_args(argv)
    try:
        verify_installed(LYCHEE, arguments.lychee)
        reports = link_reports(
            arguments.lychee.absolute(), arguments.root, online=arguments.online
        )
    except (OSError, UnicodeError, ExecutablePinError, RepositoryError) as error:
        print(error, file=sys.stderr)
        return 1
    for report in reports:
        print(report, file=sys.stderr)
    if reports:
        return 1
    print("Every link of the Markdown pages holds")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
