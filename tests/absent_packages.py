# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — run a real child in which chosen installed packages are absent
"""Run code in this interpreter with chosen installed packages really absent.

A test of how the product behaves without an optional extra needs an
interpreter in which the extra is not installed, not one whose import a
stand-in refuses. This module builds a site directory that links every entry
of the running interpreter's site-packages except the named packages'
modules and metadata, and starts the child with only that directory as its
site. The import machinery then finds nothing for the absent packages, as in
an environment that never installed them; every other package, the
coverage start-up hook among them, is the real installed one.
"""

from __future__ import annotations

import site
import sys
from collections.abc import Sequence
from pathlib import Path

import rigor_foundry


def site_without(prefixes: Sequence[str], destination: Path) -> Path:
    """Link this interpreter's site-packages into ``destination``, leaving packages out.

    Parameters
    ----------
    prefixes : Sequence[str]
        Lower-case module-name prefixes, such as ``tree_sitter``; an entry whose
        name, with dashes read as underscores, starts with one is left out.
    destination : Path
        A new directory to fill with links.

    Returns
    -------
    Path
        The filled site directory.
    """
    destination.mkdir()
    for directory in site.getsitepackages():
        root = Path(directory)
        # A Debian or Ubuntu system Python, and a virtual environment made from
        # one, also names dist-packages directories that do not exist; a
        # standalone build or CI's setup-python lists only its own
        # site-packages, so this skip runs only under the former.
        if not root.is_dir():
            continue
        for entry in sorted(root.iterdir()):
            name = entry.name.lower().replace("-", "_")
            link = destination / entry.name
            if any(name.startswith(prefix) for prefix in prefixes) or link.is_symlink():
                continue
            link.symlink_to(entry)
    return destination


def command_without(
    prefixes: Sequence[str], directory: Path, code: str, *arguments: str
) -> list[str]:
    """Return a command running ``code`` with the named packages absent.

    The child is this interpreter, isolated (``-I``) and without its own site
    (``-S``); it adds the filtered site directory, then puts the package under
    test first on its path through a directory holding only a link to it, so
    neither an installed copy nor the unfiltered site-packages comes first.

    Parameters
    ----------
    prefixes : Sequence[str]
        Module-name prefixes of the packages to leave out.
    directory : Path
        A new directory for the filtered site and the package link.
    code : str
        The program the child runs.
    *arguments : str
        The program's arguments.

    Returns
    -------
    list[str]
        The child command.
    """
    directory.mkdir()
    filtered = site_without(prefixes, directory / "site-packages")
    package_root = directory / "package"
    package_root.mkdir()
    (package_root / "rigor_foundry").symlink_to(Path(rigor_foundry.__file__).resolve().parent)
    prologue = (
        f"import site, sys; site.addsitedir({str(filtered)!r}); "
        f"sys.path.insert(0, {str(package_root)!r})\n"
    )
    return [sys.executable, "-I", "-S", "-c", prologue + code, *arguments]
