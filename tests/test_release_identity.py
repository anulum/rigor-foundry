# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the binding between a package and its repository
"""Bind a package to the repository that its own manifests name, and to no other."""

from __future__ import annotations

import re

import pytest

from rigor_foundry.release_identity import require_bound_repository

PACKAGE = "example-atlas"
REPOSITORY = "Example/Atlas"
CARGO = b'[package]\nname = "example-atlas"\nversion = "1.0.0"\nlicense = "Apache-2.0"\n'
BINARY = CARGO + b'[[bin]]\nname = "atlas"\n'


def _python(links: str = "") -> bytes:
    """Return a Python manifest with these lines under ``[project.urls]``."""
    return f'[project]\nname = "{PACKAGE}"\n[project.urls]\n{links}\n'.encode()


def _bind(
    python: bytes, cargo: bytes | None = None, *, repository: str = REPOSITORY, **more: object
) -> None:
    """Bind the example package to a repository through these manifests."""
    document = {"repository": repository, "package": PACKAGE, **more}
    require_bound_repository(document, PACKAGE, python=python, cargo=cargo)


@pytest.mark.parametrize(
    "links",
    [
        'Repository = "https://github.com/example/atlas"',
        'Source = "https://github.com/example/atlas/"',
        '"Source Code" = "https://github.com/example/atlas.git"',
        'GITHUB = "https://github.com/EXAMPLE/atlas"',
        'Source = "https://github.com/example/atlas"\nGitHub = "https://github.com/Example/Atlas.git"',
        'Source = "https://git.example.org/a/b"\nGitHub = "https://github.com/example/atlas"',
        'Homepage = "https://github.com/other/site"\nSource = "https://github.com/example/atlas"',
    ],
)
def test_a_source_link_binds_the_package(links: str) -> None:
    """Accept each written form of the one repository that the source links name."""
    _bind(_python(links))


@pytest.mark.parametrize(
    "links",
    [
        "",
        'Homepage = "https://github.com/example/atlas"',
        'Source = "https://github.com/example/atlas/tree/main/python"',
        'Source = "https://git.example.org/example/atlas"',
        'Source = "http://github.com/example/atlas"',
        'Source = "https://github.com.example.org/example/atlas"',
    ],
)
def test_a_manifest_without_a_source_link_binds_nothing(links: str) -> None:
    """Refuse the matching prefix alone, another label, a folder and another host."""
    with pytest.raises(ValueError, match="no source link that names the repository"):
        _bind(_python(links))


@pytest.mark.parametrize(
    "links",
    [
        'Source = "https://github.com/other/atlas"',
        'Source = "https://github.com/example/atlas-tools"',
        'Source = "https://github.com/example/atlas"\nGitHub = "https://github.com/fork/atlas"',
    ],
)
def test_a_link_to_another_repository_is_refused(links: str) -> None:
    """Refuse another owner, another name and two answers, also beside a fitting binary."""
    for cargo in (None, BINARY):
        with pytest.raises(ValueError, match="repository mismatch"):
            _bind(_python(links), cargo)


@pytest.mark.parametrize(
    "python",
    [
        _python("Source = 5"),
        b'[project]\nurls = "https://github.com/example/atlas"\n',
        b"project = 5",
    ],
)
def test_links_of_another_shape_are_refused(python: bytes) -> None:
    """Refuse links that are no table of addresses instead of passing over them."""
    with pytest.raises(ValueError, match=re.escape("project.urls must map labels to addresses")):
        _bind(python, BINARY)


def test_the_only_binary_binds_a_package_without_a_source_link() -> None:
    """Read the Cargo manifest when the Python one links no repository."""
    for python in (b"[tool.ruff]\n", _python('Homepage = "https://example.org"')):
        _bind(python, BINARY)


@pytest.mark.parametrize(
    ("cargo", "message"),
    [
        (b"[workspace]\n", "invalid release table"),
        (CARGO, "ambiguous package repository"),
        (BINARY + b'[[bin]]\nname = "more"\n', "ambiguous package repository"),
        (BINARY.replace(b"example-atlas", b"other"), "ambiguous package repository"),
        (b'bin = ["atlas"]\n' + CARGO, "invalid binary"),
        (CARGO + b"[[bin]]\nname = 5\n", "invalid binary"),
        (CARGO + b'[[bin]]\npath = "src/main.rs"\n', "invalid binary"),
        (CARGO + b'[[bin]]\nname = "globe"\n', "repository mismatch"),
    ],
)
def test_a_cargo_manifest_without_one_matching_binary_is_refused(
    cargo: bytes, message: str
) -> None:
    """Refuse no binary, several, one of another package, and a nameless or foreign one."""
    with pytest.raises(ValueError, match=message):
        _bind(b"[tool.ruff]\n", cargo)


def test_equal_names_need_no_link() -> None:
    """Compare without case and with every run of dots, underscores and hyphens as one."""
    python = b"[tool.ruff]\n"
    _bind(python, repository="other/Example._Atlas")
    require_bound_repository(
        {"repository": "other/example-atlas"}, PACKAGE, python=python, cargo=None
    )


def test_a_distinct_name_has_to_stand_in_the_document() -> None:
    """Refuse a distinct name that the document leaves out or states otherwise."""
    python = _python('Source = "https://github.com/example/atlas"')
    with pytest.raises(ValueError, match="repository mismatch"):
        require_bound_repository({"repository": REPOSITORY}, PACKAGE, python=python, cargo=None)
    with pytest.raises(ValueError, match="package mismatch"):
        _bind(python, package="another")
