# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the repository that a released package belongs to
"""Bind the name of a released package to its repository through the committed manifests.

A package often has another name than its repository, for example with the name of the
owner in front. The project says itself where it belongs, in a file of the released
commit. A matching prefix is no such statement.
"""

from __future__ import annotations

import re
import string
import tomllib
from collections.abc import Mapping
from typing import Any, Final

_NOT_IN_A_LABEL: Final = str.maketrans("", "", string.punctuation + string.whitespace)
_SOURCE_LABELS: Final = frozenset({"source", "repository", "sourcecode", "github"})
"""The labels of a link to the source code in the Python packaging specification."""
_GITHUB_REPOSITORY: Final = re.compile(
    r"https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?"
)


def project_key(name: str) -> str:
    """Return the comparison key shared by the scanner and the document generator.

    Parameters
    ----------
    name : str
        The package, binary or repository name without its owner.

    Returns
    -------
    str
        The lowercase name with each run of dots, underscores and hyphens
        replaced by one hyphen.
    """
    return re.sub(r"[-_.]+", "-", name).lower()


def release_table(manifest: Mapping[str, Any], name: str) -> dict[str, Any]:
    """Return the table of a manifest that states the release.

    Parameters
    ----------
    manifest : Mapping[str, Any]
        The parsed manifest.
    name : str
        The table, ``project`` or ``package``.

    Returns
    -------
    dict[str, Any]
        The table, with at least a name, a version and a licence.

    Raises
    ------
    ValueError
        When the table is absent or lacks one of the three.
    """
    table = manifest.get(name)
    if not isinstance(table, dict) or not {"name", "version", "license"} <= table.keys():
        raise ValueError("invalid release table")
    return table


def _linked_repositories(python: Mapping[str, Any]) -> set[str]:
    """Return the GitHub repositories that the source links of a Python project name."""
    project = python.get("project", {})
    links = project.get("urls", {}) if isinstance(project, dict) else None
    if not isinstance(links, dict) or not all(isinstance(link, str) for link in links.values()):
        raise ValueError("project.urls must map labels to addresses")
    sources = (
        _GITHUB_REPOSITORY.fullmatch(link)
        for label, link in links.items()
        if label.translate(_NOT_IN_A_LABEL).lower() in _SOURCE_LABELS
    )
    return {found[1].lower() for found in sources if found}


def _sole_binary(cargo: Mapping[str, Any], project: str) -> str:
    """Return the name of the one binary that a Cargo package declares."""
    package = release_table(cargo, "package")
    binaries = cargo.get("bin")
    if package["name"] != project or not isinstance(binaries, list) or len(binaries) != 1:
        raise ValueError("ambiguous package repository")
    binary = binaries[0]
    if not isinstance(binary, dict) or not isinstance(binary.get("name"), str):
        raise ValueError("invalid binary")
    return str(binary["name"])


def require_bound_repository(
    document: Mapping[str, Any], project: str, *, python: bytes, cargo: bytes | None
) -> None:
    """Refuse a repository that the released project does not name as its own.

    Equal names need nothing more. A distinct one has to stand in the document's
    ``package``. Then a source link in ``[project.urls]`` has to name the repository, or,
    in a manifest without such a link, the only ``[[bin]]`` of the Cargo package.

    Parameters
    ----------
    document : Mapping[str, Any]
        The scanner document with ``repository`` as ``OWNER/NAME`` and, for a distinct
        package name, ``package``.
    project : str
        The package name in the committed manifest.
    python : bytes
        The committed ``pyproject.toml``.
    cargo : bytes | None
        The committed root ``Cargo.toml``, or ``None`` when there is none.

    Raises
    ------
    ValueError
        When the document names another package, or no committed manifest binds the
        package to the repository.
    """
    if "package" in document and document["package"] != project:
        raise ValueError("package mismatch")
    repository = str(document["repository"])
    name = project_key(repository.rsplit("/", 1)[-1])
    if name == project_key(project):
        return
    if "package" not in document:
        raise ValueError("repository mismatch")
    linked = _linked_repositories(tomllib.loads(python.decode()))
    if linked:
        bound = linked == {repository.lower()}
    elif cargo is not None:
        bound = project_key(_sole_binary(tomllib.loads(cargo.decode()), project)) == name
    else:
        raise ValueError("project.urls has no source link that names the repository")
    if not bound:
        raise ValueError("repository mismatch")
