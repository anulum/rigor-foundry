# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the binding between a package and its repository
"""Bind a package to the repository that its own manifests name, and to no other."""

from __future__ import annotations

import json
import re

import pytest

from rigor_foundry.release_identity import (
    described_release,
    has_no_package,
    require_bound_repository,
)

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


CITATION = b"cff-version: 1.2.0\ntitle: Circuit Atlas\nversion: 0.1.0\nlicense: Apache-2.0\n"
CODEMETA = {
    "name": "Circuit Atlas",
    "version": "0.1.0",
    "license": "https://spdx.org/licenses/Apache-2.0",
    "codeRepository": "https://github.com/example/atlas",
}


@pytest.mark.parametrize(
    ("python", "cargo", "expected"),
    [
        pytest.param(b"[tool.ruff]\n", None, True, id="tools alone"),
        pytest.param(b"", None, True, id="no manifest"),
        pytest.param(_python(), None, False, id="a Python project"),
        pytest.param(b"[tool.ruff]\n", CARGO, False, id="a Cargo package"),
        pytest.param(b"", b"[workspace]\n", False, id="a workspace has packages elsewhere"),
        pytest.param(b"[project", None, False, id="a malformed manifest"),
    ],
)
def test_only_a_repository_without_a_manifest_of_a_package_is_described(
    python: bytes, cargo: bytes | None, expected: bool
) -> None:
    """A manifest that states a package, or may do so, is never passed over."""
    assert has_no_package(python, cargo) is expected


@pytest.mark.parametrize("repository", [None, "example/atlas", REPOSITORY])
def test_two_agreeing_descriptions_state_the_release(repository: str | None) -> None:
    """The name is the one on GitHub, not the title that people read."""
    assert described_release(CITATION, json.dumps(CODEMETA).encode(), repository=repository) == {
        "name": "atlas",
        "version": "0.1.0",
        "license": "Apache-2.0",
    }


@pytest.mark.parametrize(
    ("citation", "changes", "message"),
    [
        pytest.param(b"title: Atlas\n", {}, "a version and one licence", id="no version"),
        pytest.param(
            CITATION.replace(b" Apache-2.0", b"\n  - Apache-2.0\n  - MIT"),
            {},
            "a version and one licence",
            id="a choice of licences",
        ),
        pytest.param(CITATION, {"version": "0.2.0"}, "different versions", id="another version"),
        pytest.param(CITATION, {"license": "Apache-2.0"}, "different licences", id="no address"),
        pytest.param(
            CITATION,
            {"license": "https://spdx.org/licenses/MIT"},
            "different licences",
            id="another licence",
        ),
        pytest.param(
            CITATION.replace(b"Apache-2.0", b"Apache-2.0 AND MIT"),
            {"license": "https://spdx.org/licenses/Apache-2.0 AND MIT"},
            "one licence of the SPDX list",
            id="two licences in one text",
        ),
        pytest.param(
            CITATION.replace(b"Apache-2.0", b"LicenseRef-Own"),
            {"license": "https://spdx.org/licenses/LicenseRef-Own"},
            "one licence of the SPDX list",
            id="a licence of its own",
        ),
        pytest.param(
            CITATION + b"repository-code: https://github.com/example/other\n",
            {},
            "repository-code in CITATION.cff names another repository",
            id="another repository in the citation",
        ),
        pytest.param(
            CITATION + b"repository-code: https://git.example.org/example/atlas\n",
            {},
            "repository-code in CITATION.cff names another repository",
            id="another host in the citation",
        ),
        pytest.param(
            CITATION + b"url: http://www.github.com/Example/Other/releases\n",
            {},
            "url in CITATION.cff names another repository",
            id="a page of another repository",
        ),
        pytest.param(
            CITATION,
            {"codeRepository": "https://github.com/example/.."},
            "no repository on GitHub",
            id="two dots are no name",
        ),
        pytest.param(
            CITATION,
            {"codeRepository": "https://github.com/./atlas"},
            "no repository on GitHub",
            id="a dot is no owner",
        ),
        pytest.param(CITATION, {"codeRepository": None}, "no repository on GitHub", id="nowhere"),
        pytest.param(
            CITATION,
            {"codeRepository": "https://github.com/example/other"},
            "another repository",
            id="another repository",
        ),
    ],
)
def test_descriptions_that_disagree_are_refused(
    citation: bytes, changes: dict[str, object], message: str
) -> None:
    """A document never states what only one of the two files says."""
    described = json.dumps({**CODEMETA, **changes}).encode()
    with pytest.raises(ValueError, match=message):
        described_release(citation, described, repository=REPOSITORY)


@pytest.mark.parametrize(
    "links",
    [
        b"url: https://example.org/\n",
        b"url: https://github.com/example\n",
        b"url: https://github.com/example/atlas/releases\n",
        b"repository-code: https://github.com/Example/Atlas.git\n",
        b"repository: https://archive.example.org/7\nrepository-code: https://github.com/example/atlas\n",
    ],
)
def test_a_citation_may_link_to_other_places(links: bytes) -> None:
    """Only a link that names a repository on GitHub, or the source code, can contradict."""
    described = json.dumps(CODEMETA).encode()
    release = described_release(CITATION + links, described, repository=REPOSITORY)
    assert release["name"] == "atlas"


@pytest.mark.parametrize(
    ("citation", "codemeta", "message"),
    [
        pytest.param(b"- a list\n", b"{}", "expected-mapping", id="a list as citation"),
        pytest.param(CITATION, b"[]", "not an object", id="a list as description"),
        pytest.param(CITATION, b'{"version": "1", "version": "2"}', "repeats", id="twice"),
    ],
)
def test_malformed_descriptions_are_refused(
    citation: bytes, codemeta: bytes, message: str
) -> None:
    """A file of another shape ends the export with its reason."""
    with pytest.raises(ValueError, match=message):
        described_release(citation, codemeta, repository=REPOSITORY)
