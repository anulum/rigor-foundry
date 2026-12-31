# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the documents of a repository without a package
"""Export and stage the release of a repository that states no package in a manifest."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from addendum_record_support import Addendum, build_addendum
from release_export_support import CLAIMS, REPOSITORY, Parts, Release, build_release, sha256

from rigor_foundry.addendum_g import declared_paths, generate, stage_files
from rigor_foundry.release_export import ReleaseExport, export_release
from rigor_foundry.tier0_repository import RepositoryError

CITATION = "cff-version: 1.2.0\ntitle: The Demo\nversion: 1.2.0\nlicense: Apache-2.0\n"
CODEMETA = json.dumps(
    {
        "name": "The Demo",
        "version": "1.2.0",
        "license": "https://spdx.org/licenses/Apache-2.0",
        "codeRepository": f"https://github.com/{REPOSITORY}",
    }
)
DESCRIBED = {
    "pyproject.toml": "[tool.ruff]\n",
    "CITATION.cff": CITATION,
    "codemeta.json": CODEMETA,
}


def _release(root: Path, **changes: str) -> Release:
    """Build a release without a package, with some files changed."""
    names = {"citation": "CITATION.cff", "codemeta": "codemeta.json", "cargo": "Cargo.toml"}
    changed = {names[key]: text for key, text in changes.items()}
    return build_release(root, Parts(sources={**DESCRIBED, **changed}))


def _export(release: Release) -> ReleaseExport:
    """Export the release with its committed claims."""
    return export_release(release.tree, release.files, claims_path=CLAIMS)


def test_the_two_descriptions_stand_in_for_a_manifest(tmp_path: Path) -> None:
    """The documents name the repository, and the statement binds both files.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository and the staged files.
    """
    release = _release(tmp_path / "demo")
    release.repository.write_text("codemeta.json", CODEMETA.replace("1.2.0", "9.9.9"))
    document = _export(release).document
    assert "package" not in document
    source, output = tmp_path / "input.json", tmp_path / "staged"
    source.write_text(json.dumps(document), encoding="utf-8")
    assert stage_files(release.tree.path, source, output) == 0
    predicate = json.loads((output / "conformance.intoto.json").read_text())["predicate"]
    assert (predicate["project"], predicate["version"], predicate["license"]) == (
        *("demo", "1.2.0"),
        "Apache-2.0",
    )
    assert predicate["files"]["CITATION.cff"] == sha256(CITATION)
    assert predicate["files"]["codemeta.json"] == sha256(CODEMETA)
    page = (output / "COMPLIANCE.md").read_text(encoding="utf-8")
    assert page.startswith(f"# Compliance\n\n{REPOSITORY} 1.2.0 ")


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        pytest.param(
            {"codemeta": CODEMETA.replace(REPOSITORY, "anulum/other")},
            "another repository",
            id="another repository",
        ),
        pytest.param(
            {"citation": CITATION.replace("1.2.0\nl", "1.3.0\nl")},
            "different versions",
            id="another version",
        ),
        pytest.param(
            {"citation": CITATION + "repository-code: https://github.com/anulum/other\n"},
            "names another repository",
            id="another repository in the citation",
        ),
        pytest.param(
            {"cargo": '[workspace]\nmembers = ["one"]\n'},
            "invalid release table",
            id="a workspace of packages",
        ),
    ],
)
def test_an_export_without_a_package_keeps_its_refusals(
    tmp_path: Path, changes: dict[str, str], message: str
) -> None:
    """Descriptions that disagree export nothing, and a manifest is never passed over.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    changes : dict[str, str]
        The files that differ from the accepted release.
    message : str
        The reason of the refusal.
    """
    release = _release(tmp_path / "demo", **changes)
    with pytest.raises(ValueError, match=message):
        _export(release)


@pytest.mark.parametrize(
    ("path", "text"),
    [
        ("pyproject.toml", '[build-system]\nrequires = ["hatchling"]\n'),
        ("pyproject.toml", '[tool.poetry]\nname = "demo"\nversion = "2.0.0"\n'),
        ("pyproject.toml", '[tool.uv.workspace]\nmembers = ["packages/*"]\n'),
        ("packages/one/pyproject.toml", '[project]\nname = "one"\n'),
        ("packages/one/pyproject.toml", "[project"),
        ("setup.py", "from setuptools import setup\nsetup()\n"),
        ("setup.cfg", "[flake8]\n[metadata]\nname = demo\n"),
        ("cores/rust/Cargo.toml", '[package]\nname = "demo"\n'),
        ("go.mod", "module example.org/demo\n"),
        ("package.json", '{"name": "demo", "version": "2.0.0"}\n'),
        ("web/package.json", '{"private": "true"}\n'),
        ("web/package.json", "[]\n"),
        ("web/package.json", "{\n"),
        ("Project.toml", 'name = "Demo"\nuuid = "8d3c4b1e-5a72-4f0e-9d51-7a4c2b6e8f12"\n'),
        ("Project.toml", "name\n"),
        ("lakefile.toml", 'name = "demo"\n'),
        ("lakefile.lean", "package demo\n"),
    ],
)
def test_no_manifest_of_a_package_is_passed_over(tmp_path: Path, path: str, text: str) -> None:
    """The export stops and names the file, in every ecosystem and in every folder.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    path : str
        The manifest.
    text : str
        Its text.
    """
    release = build_release(tmp_path / "demo", Parts(sources={**DESCRIBED, path: text}))
    with pytest.raises(ValueError, match=f"^{re.escape(path)} states a package"):
        _export(release)


def test_what_only_serves_the_repository_is_no_package(tmp_path: Path) -> None:
    """Tools, environments, proofs and helpers of the workflows leave the way open.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    helpers = {
        "pyproject.toml": '[tool.uv]\nmanaged = false\n[dependency-groups]\ndev = ["ruff"]\n',
        "tools/pyproject.toml": 'tool = "none"\n',
        "docs/pyproject.toml": '[tool]\nuv = "none"\n',
        "setup.cfg": "[flake8]\nmax-line-length = 99\n",
        "package.json": '{"private": true, "devDependencies": {}}\n',
        "Project.toml": '[deps]\nTest = "8dfed614-e22c-5e08-85e1-65c5234f0b40"\n',
        "proofs/lakefile.toml": 'name = "proofs"\n',
        ".github/web-checks/package.json": '{"name": "web-checks", "version": "1.0.0"}\n',
        "docs/Cargo.toml.md": "# About a manifest\n",
    }
    release = build_release(tmp_path / "demo", Parts(sources={**DESCRIBED, **helpers}))
    assert _export(release).document["repository"] == REPOSITORY


def test_a_repository_with_a_package_is_not_described(tmp_path: Path) -> None:
    """Descriptions that disagree with the manifest change neither input nor statement.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    parts = Parts(sources={"CITATION.cff": "version: 9.9.9\n", "codemeta.json": "{}\n"})
    release = build_release(tmp_path / "demo", parts)
    document = _export(release).document
    manifest = b"[project]\n"
    assert not {"CITATION.cff", "codemeta.json"} & declared_paths(
        document, pylock=False, manifest=manifest
    )
    staged = generate(release.tree.path, document, revision=release.tree.revision)
    files = json.loads(staged["conformance.intoto.json"])["predicate"]["files"]
    assert not {"CITATION.cff", "codemeta.json"} & files.keys()


@pytest.fixture
def recorded(tmp_path: Path) -> Addendum:
    """Return a repository without a package whose documents and their record are committed."""
    described = {
        "pyproject.toml": b"[tool.ruff]\n",
        "CITATION.cff": b"cff-version: 1.2.0\nversion: 1.0.0\nlicense: Apache-2.0\n",
        "codemeta.json": CODEMETA.replace(REPOSITORY, "example/example")
        .replace("1.2.0", "1.0.0")
        .encode(),
    }
    return build_addendum(tmp_path, described)


def test_a_record_cannot_pass_over_the_manifest_of_a_package(recorded: Addendum) -> None:
    """The replay holds the source commit to the same rule as the generator.

    Parameters
    ----------
    recorded : Addendum
        The repository with its record.
    """
    assert recorded.judge()[1]["replayed"] is True
    recorded.repository.write_bytes("native/go.mod", b"module example.org/native\n")
    recorded.recommit()
    recorded.record["source_revision"] = recorded.tree.revision
    problem = "native/go.mod states a package that the generator does not read"
    assert problem in recorded.judge()[1]["problems"]


def test_a_source_commit_that_git_cannot_list_is_refused(recorded: Addendum) -> None:
    """A folder that is missing from the store may hold a package, so nobody passes over it.

    Parameters
    ----------
    recorded : Addendum
        The repository with its record.
    """
    folder = recorded.blob(".github")
    (recorded.repository.root / ".git/objects" / folder[:2] / folder[2:]).unlink()
    with pytest.raises(RepositoryError, match="git ls-tree failed in example"):
        recorded.judge()
