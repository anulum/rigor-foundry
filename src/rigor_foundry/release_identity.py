# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the repository that a released package belongs to
"""Bind the name of a release to its repository through files of the released commit.

A package often has another name than its repository, for example with the name of the
owner in front. The project says itself where it belongs, in a file of the released
commit. A matching prefix is no such statement.

A repository without a package has no manifest that states a release. Its citation file and
its CodeMeta description do, and they have to say the same.
"""

from __future__ import annotations

import re
import string
from collections.abc import Callable, Mapping
from typing import Any, Final

from .jcs import load_json_document
from .toml_documents import parse_toml
from .workflow_yaml import parse_workflow_yaml

_NOT_IN_A_LABEL: Final = str.maketrans("", "", string.punctuation + string.whitespace)
_SOURCE_LABELS: Final = frozenset({"source", "repository", "sourcecode", "github"})
"""The labels of a link to the source code in the Python packaging specification."""
_GITHUB_REPOSITORY: Final = re.compile(
    r"https://github\.com/((?!\.+/)[A-Za-z0-9_.-]+/(?!\.{1,2}(?:\.git)?/?$)[A-Za-z0-9_.-]+?)"
    r"(?:\.git)?/?"
)
"""The address of a repository; ``.`` and ``..`` are no names."""
_GITHUB_LINK: Final = re.compile(
    r"https?://(?:www\.)?github\.com/([^/?#]+/[^/?#]+)", re.IGNORECASE
)
"""The start of any address below a repository."""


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


DESCRIPTIONS: Final = ("CITATION.cff", "codemeta.json")
"""The two files that state the release of a repository without a package."""

_SPDX_LICENCES: Final = "https://spdx.org/licenses/"
_SPDX_LICENCE: Final = re.compile(r"(?!LicenseRef-)[A-Za-z0-9.-]+")
"""One identifier of the SPDX list; a licence of the project's own has no address there."""


def _is_python_package(data: bytes) -> bool:
    """Return whether a ``pyproject.toml`` states a package, or a workspace that holds some."""
    try:
        manifest = parse_toml(data.decode())
    except ValueError:
        return True
    tools = manifest.get("tool")
    uv = tools.get("uv") if isinstance(tools, dict) else None
    return (
        not {"project", "build-system"}.isdisjoint(manifest)
        or (isinstance(tools, dict) and "poetry" in tools)
        or (isinstance(uv, dict) and "workspace" in uv)
    )


def _is_julia_package(data: bytes) -> bool:
    """Return whether a ``Project.toml`` states a package and not only an environment."""
    try:
        return {"name", "uuid"} <= parse_toml(data.decode()).keys()
    except ValueError:
        return True


def _is_npm_package(data: bytes) -> bool:
    """Return whether a ``package.json`` states a package that npm would publish."""
    try:
        manifest = load_json_document(data, label="package.json")
    except ValueError:
        return True
    return not (isinstance(manifest, dict) and manifest.get("private") is True)


_STATES_A_PACKAGE: Final[Mapping[str, Callable[[bytes], bool]]] = {
    "Cargo.toml": lambda _data: True,
    "Project.toml": _is_julia_package,
    "go.mod": lambda _data: True,
    "package.json": _is_npm_package,
    "pyproject.toml": _is_python_package,
    "setup.cfg": lambda data: re.search(rb"^\[metadata\]", data, re.MULTILINE) is not None,
    "setup.py": lambda _data: True,
}
"""The manifests of the ecosystems, each with what tells whether it states a package."""

_LAKEFILES: Final = frozenset({"lakefile.lean", "lakefile.toml"})
"""At the root they state a package; in a folder they build proofs about the repository."""


def states_a_package(path: str, read: Callable[[str], bytes]) -> bool:
    """Return whether a committed file is a manifest that states a package.

    Parameters
    ----------
    path : str
        The path of the file in the repository.
    read : Callable[[str], bytes]
        Gives the bytes of a file by its path. Only a manifest is read.

    Returns
    -------
    bool
        ``True`` for a manifest that states a package or cannot be read. Helpers of the
        workflows below ``.github`` are no packages of the repository.
    """
    judge = _STATES_A_PACKAGE.get(path.rpartition("/")[2])
    return path in _LAKEFILES or (
        judge is not None and not path.startswith(".github/") and judge(read(path))
    )


def package_manifest(git: Callable[..., bytes], revision: str) -> str | None:
    """Return the first committed manifest that states a package, in any folder.

    Parameters
    ----------
    git : Callable[..., bytes]
        Runs Git in the repository with the given arguments and returns what it prints.
    revision : str
        The commit.

    Returns
    -------
    str | None
        The path, or ``None``. :func:`states_a_package` says what counts.
    """
    listed = git("ls-tree", "-r", "-z", "--name-only", revision)
    for path in sorted(listed.decode("utf-8", "surrogateescape").split("\0")):
        if states_a_package(path, lambda name: git("show", f"{revision}:{name}")):
            return path
    return None


def has_no_package(python: bytes, cargo: bytes | None) -> bool:
    """Return whether neither manifest at the root that states a release does so.

    Parameters
    ----------
    python : bytes
        The committed ``pyproject.toml``, empty when there is none.
    cargo : bytes | None
        The committed root ``Cargo.toml``, or ``None`` when there is none.

    Returns
    -------
    bool
        ``True`` without a ``Cargo.toml`` and without a ``[project]`` table. A Cargo
        workspace has its packages elsewhere, so its manifest is never passed over, and a
        malformed ``pyproject.toml`` is left for the reader that refuses it. Whoever
        collects the inputs also asks :func:`package_manifest`.
    """
    if cargo is not None:
        return False
    try:
        return "project" not in parse_toml(python.decode())
    except ValueError:
        return False


def described_release(citation: bytes, codemeta: bytes, *, repository: object) -> dict[str, Any]:
    """Return the release that the two descriptions of a repository without a package state.

    Parameters
    ----------
    citation : bytes
        The committed ``CITATION.cff`` with ``version`` and one ``license``. Its
        ``repository-code``, and a ``url`` or ``repository`` on GitHub, are held against
        the other file.
    codemeta : bytes
        The committed ``codemeta.json`` with ``version``, ``license`` as the address of an
        SPDX licence, and ``codeRepository`` on GitHub.
    repository : object
        The repository of the documents as ``OWNER/NAME``, or ``None`` when nobody named one.

    Returns
    -------
    dict[str, Any]
        The ``name`` of the repository on GitHub, the ``version`` and the ``license``.

    Raises
    ------
    ValueError
        When a file is malformed or lacks one of these fields, the files state different
        versions or licences, or they describe another repository. Several licences in a
        citation file are a choice between them, which no document can state.
    """
    cited = parse_workflow_yaml(citation.decode()).mapping()
    described = load_json_document(codemeta, label="codemeta.json")
    if not isinstance(described, dict):
        raise ValueError("codemeta.json is not an object")
    if not {"version", "license"} <= cited.keys() or cited["license"].kind != "scalar":
        raise ValueError("CITATION.cff has to state a version and one licence")
    version, licence = cited["version"].scalar(), cited["license"].scalar()
    if described.get("version") != version:
        raise ValueError("CITATION.cff and codemeta.json state different versions")
    if _SPDX_LICENCE.fullmatch(licence) is None:
        raise ValueError("CITATION.cff has to state one licence of the SPDX list")
    if described.get("license") != _SPDX_LICENCES + licence:
        raise ValueError("CITATION.cff and codemeta.json state different licences")
    address = _GITHUB_REPOSITORY.fullmatch(str(described.get("codeRepository")))
    if address is None:
        raise ValueError("codemeta.json names no repository on GitHub")
    if repository is not None and address[1].lower() != str(repository).lower():
        raise ValueError("codemeta.json describes another repository")
    for field in ("repository-code", "repository", "url"):
        link = _GITHUB_LINK.match(cited[field].scalar()) if field in cited else None
        own = link is not None and link[1].lower().removesuffix(".git") == address[1].lower()
        if not own and (link is not None or (field == "repository-code" and field in cited)):
            raise ValueError(f"{field} in CITATION.cff names another repository")
    return {"name": address[1].split("/")[1], "version": version, "license": licence}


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
    linked = _linked_repositories(parse_toml(python.decode()))
    if linked:
        bound = linked == {repository.lower()}
    elif cargo is not None:
        bound = project_key(_sole_binary(parse_toml(cargo.decode()), project)) == name
    else:
        raise ValueError("project.urls has no source link that names the repository")
    if not bound:
        raise ValueError("repository mismatch")
