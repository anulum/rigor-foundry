# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — whether a repository can hold a package at all
"""Tell a repository without any package from one that did not declare its package.

Some practices are about a package that others install. A repository of documents, proofs or
tools has none, and nobody can follow them there. Where code lies as in a package, or a
manifest of any language states one, the question stays open.
"""

from __future__ import annotations

import posixpath

from .release_identity import states_a_package
from .tier0_published_crates import publishes_a_crate
from .tier0_repository import CommittedTree
from .tier0_source import path_exclusion, source_exclusion

_PYTHON_MANIFESTS = frozenset({"pyproject.toml", "setup.cfg", "setup.py"})
_FOLDERS_OF_TOOLS = frozenset({"scripts", "tools"})

NO_PACKAGE = (
    "the repository holds no package: no manifest of its own states one that others could "
    "install, and no Python code lies in src or in a package folder"
)
"""Why the rows about a package do not apply, for the reader of the result."""


def _states_one(committed: CommittedTree, path: str) -> bool:
    """Return whether a first-party file is a manifest that states a package."""
    return (
        states_a_package(path, lambda name: committed.show(name).encode())
        and path_exclusion(path) is None
    )


def could_hold_a_python_package(committed: CommittedTree) -> bool:
    """Return whether others could import Python code of the repository.

    Parameters
    ----------
    committed : CommittedTree
        The repository.

    Returns
    -------
    bool
        True when a Python manifest states a package in any folder, or when first-party code
        lies in ``src`` or beside an ``__init__.py``. Folders of tools and tests do not count.
    """
    files = committed.files
    packages = {posixpath.dirname(path) for path in files if path.endswith("__init__.py")}
    return any(
        _states_one(committed, path)
        for path in files
        if posixpath.basename(path) in _PYTHON_MANIFESTS
    ) or any(
        source_exclusion(committed, path) is None
        for path in files
        if path.endswith(".py")
        and path.partition("/")[0] not in _FOLDERS_OF_TOOLS
        and (path.startswith("src/") or posixpath.dirname(path) in packages)
    )


def could_hold_a_package(committed: CommittedTree) -> bool:
    """Return whether others could install or import anything of the repository.

    Parameters
    ----------
    committed : CommittedTree
        The repository.

    Returns
    -------
    bool
        True for what :func:`could_hold_a_python_package` finds, for a crate that Cargo may
        publish, and for a manifest of another language that states a package. A
        ``package.json`` with ``"private": true`` states none.
    """
    return (
        could_hold_a_python_package(committed)
        or publishes_a_crate(committed)
        or any(
            _states_one(committed, path)
            for path in committed.files
            if posixpath.basename(path) != "Cargo.toml"
        )
    )
