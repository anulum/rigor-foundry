# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of public staging under an own licence
"""Stage real releases of a project whose licence SPDX does not list."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from release_export_support import CLAIMS, REPOSITORY, SOURCES, Parts, Release, build_release

from rigor_foundry.addendum_g import declared_paths, generate
from rigor_foundry.conformance import OUTPUTS, STATEMENT
from rigor_foundry.public_licence import declared_licence_texts, refuse_open_source_claims
from rigor_foundry.release_export import export_release

NAME = "LicenseRef-Demo-1.0"
TEXT = f"LICENSES/{NAME}.txt"
OWN = {
    name: SOURCES[name].replace("Apache-2.0", NAME) for name in ("REUSE.toml", "pyproject.toml")
} | {TEXT: "Licensed by signed agreement only.\n"}


def _release(root: Path, **sources: str) -> Release:
    """Return one tagged release under the own licence, with some files changed."""
    return build_release(root / "demo", Parts(sources={**OWN, **sources}))


@pytest.fixture(scope="module")
def release(tmp_path_factory: pytest.TempPathFactory) -> Release:
    """Return one complete release, which no test changes on disk."""
    return _release(tmp_path_factory.mktemp("release"))


@pytest.fixture
def document(release: Release) -> dict[str, Any]:
    """Return the staging input of the release, for a test to change."""
    return copy.deepcopy(export_release(release.tree, release.files, claims_path=CLAIMS).document)


def _stage(release: Release, document: dict[str, Any]) -> dict[str, bytes]:
    """Return the staged files of the release's commit."""
    return generate(release.tree.path, document, revision=release.tree.revision)


def test_every_document_of_a_public_project_names_its_licence(
    release: Release, document: dict[str, Any]
) -> None:
    """A copy of any one file says under which licence it stands, and none says open source."""
    files = _stage(release, document)
    assert set(files) == set(OUTPUTS)
    for name in ("README.md", "COMPLIANCE.md", "PRACTICES.md"):
        assert files[name].decode().count(f"\nLicence: [{NAME}]({TEXT})\n") == 1
    assert json.loads(files["discoverability.json"])["license"] == NAME
    assert json.loads(files["software.jsonld"])["license"] == [
        f"https://github.com/{REPOSITORY}/blob/v1.2.0/{TEXT}"
    ]
    assert json.loads(files[STATEMENT])["predicate"]["license"] == NAME
    assert not any(b"open source" in data.lower() for data in files.values())


def test_a_private_project_is_staged_as_before(release: Release, document: dict[str, Any]) -> None:
    """Private staging needs no licence text, and its documents carry no licence line."""
    document["visibility"] = document["settings_snapshot"]["remote"]["visibility"] = "private"
    files = _stage(release, document)
    assert not any(b"Licence: [" in files[name] for name in OUTPUTS)
    assert "license" not in json.loads(files["software.jsonld"])
    assert "license" not in json.loads(files["discoverability.json"])


def test_a_private_repository_is_never_staged_in_public(
    release: Release, document: dict[str, Any]
) -> None:
    """The word of the document does not count against the settings of the repository."""
    document["settings_snapshot"]["remote"]["visibility"] = "private"
    with pytest.raises(ValueError, match="contradicts the visibility"):
        _stage(release, document)


@pytest.mark.parametrize("visibility", ["internal", "", None, True])
def test_only_a_public_repository_counts_as_public(
    release: Release, document: dict[str, Any], visibility: object
) -> None:
    """An unknown state is refused like a private one."""
    document["settings_snapshot"]["remote"]["visibility"] = visibility
    with pytest.raises(ValueError, match="contradicts the visibility"):
        _stage(release, document)


def test_a_snapshot_without_settings_says_nothing(
    release: Release, document: dict[str, Any]
) -> None:
    """A snapshot that leaves the visibility out does not make a project public."""
    empty: list[object] = [{}, None, "public"]
    for remote in empty:
        document["settings_snapshot"]["remote"] = remote
        with pytest.raises(ValueError, match="contradicts the visibility"):
            _stage(release, document)
    del document["settings_snapshot"]["remote"]
    with pytest.raises(ValueError, match="contradicts the visibility"):
        _stage(release, document)


def test_a_missing_snapshot_leaves_private_staging_alone(
    release: Release, document: dict[str, Any]
) -> None:
    """Without the settings the project is treated as private."""
    del document["settings_snapshot"]
    with pytest.raises(ValueError, match="requires private staging, unless a settings snapshot"):
        _stage(release, document)
    document["visibility"] = "private"
    assert set(_stage(release, document)) == set(OUTPUTS)


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"repository": "anulum/other"}, "of another repository or commit"),
        ({"revision": "b" * 40}, "of another repository or commit"),
        ({"schema_version": "rigor.tier0.snapshot.v4"}, "the snapshot schema must be"),
        ({"note": ""}, "the snapshot has unknown fields"),
    ],
)
def test_the_snapshot_has_to_be_of_this_commit(
    release: Release, document: dict[str, Any], changes: dict[str, str], message: str
) -> None:
    """The settings of another repository or another day prove nothing here."""
    document["settings_snapshot"] |= changes
    with pytest.raises(ValueError, match=message):
        _stage(release, document)


def test_the_first_snapshot_form_is_refused(release: Release, document: dict[str, Any]) -> None:
    """It cannot say which repository and commit it shows."""
    document["settings_snapshot"] = {
        "schema_version": "rigor.tier0.snapshot.v1",
        "remote": {"visibility": "public"},
    }
    with pytest.raises(ValueError, match="does not name its repository and commit"):
        _stage(release, document)


def test_a_project_under_a_listed_licence_cannot_contradict_its_snapshot(tmp_path: Path) -> None:
    """The snapshot is checked whenever it is there, not only for an own licence."""
    plain = build_release(tmp_path / "demo")
    document: dict[str, Any] = copy.deepcopy(
        export_release(plain.tree, plain.files, claims_path=CLAIMS).document
    )
    assert not any(b"Licence: [" in data for data in _stage(plain, document).values())
    document["settings_snapshot"]["remote"]["visibility"] = "private"
    with pytest.raises(ValueError, match="contradicts the visibility"):
        _stage(plain, document)


@pytest.mark.parametrize("text", [None, " \n"])
def test_the_licence_text_has_to_be_committed(tmp_path: Path, text: str | None) -> None:
    """A reader of the public documents must be able to read the licence they name."""
    sources = {name: data for name, data in OWN.items() if name != TEXT}
    release = build_release(
        tmp_path / "demo",
        Parts(sources=sources if text is None else {**sources, TEXT: text}),
    )
    with pytest.raises(ValueError, match=r"^the licence LicenseRef-Demo-1\.0 has no committed"):
        export_release(release.tree, release.files, claims_path=CLAIMS)


def test_every_own_licence_of_an_expression_needs_its_text(tmp_path: Path) -> None:
    """The second own licence is not covered by the text of the first."""
    second = "LicenseRef-Second"
    sources = {
        "pyproject.toml": SOURCES["pyproject.toml"].replace(
            "Apache-2.0", f"Apache-2.0 AND {NAME} AND {second}"
        ),
        "REUSE.toml": SOURCES["REUSE.toml"].replace(
            '"Apache-2.0"', f'["Apache-2.0", "{NAME}", "{second}"]'
        ),
    }
    release = _release(tmp_path / "one", **sources)
    with pytest.raises(ValueError, match="the licence LicenseRef-Second has no committed text"):
        export_release(release.tree, release.files, claims_path=CLAIMS)
    both = _release(tmp_path / "two", **sources, **{f"LICENSES/{second}.txt": "Ask first.\n"})
    document = export_release(both.tree, both.files, claims_path=CLAIMS).document
    readme = _stage(both, copy.deepcopy(document))["README.md"].decode()
    assert f"Licence: [{NAME}]({TEXT}) · [{second}](LICENSES/{second}.txt)\n" in readme


def test_a_readme_that_says_open_source_is_refused(tmp_path: Path) -> None:
    """The sentence would be published next to a licence that says otherwise."""
    readme = SOURCES["README.md"] + "\nDemo is an **open-source** tool.\n"
    release = _release(tmp_path, **{"README.md": readme})
    with pytest.raises(ValueError, match="the README calls the project open source: 'is an open"):
        export_release(release.tree, release.files, claims_path=CLAIMS)


def test_a_topic_that_says_open_source_is_refused(
    release: Release, document: dict[str, Any]
) -> None:
    """Topics become public keywords."""
    document["scan"]["claims"][0]["topic"] = "open-source"
    with pytest.raises(ValueError, match="a topic calls the project open source"):
        _stage(release, document)


@pytest.mark.parametrize(
    "text",
    [
        "Demo is open source.",
        "Demo is\nopen source.",
        "Demo is now fully open-source.",
        "Its parts are free and open source.",
        "An open-source project for clocks.",
        "Released under an Open Source licence.",
        "Opensource software for clocks.",
    ],
)
def test_the_plain_statements_are_found(text: str) -> None:
    """Emphasis, line ends, case and spelling do not hide them."""
    with pytest.raises(ValueError, match="the README calls the project open source"):
        refuse_open_source_claims(text, ())


@pytest.mark.parametrize(
    "text",
    [
        "Proprietary fabric. **Not open\nsource** — licensed to named licensees.",
        "Demo is not open source.",
        "This is not an open-source project and not open source software.",
        "The open-source core provides the primitives.",
        "Interoperability stays in the open-source core.",
        "<!-- begin generated standards -->\n[Open Source Project Security Baseline](C.md)\n"
        "<!-- end generated standards -->\nDemo.",
    ],
)
def test_other_sentences_pass(text: str) -> None:
    """A denial, another project's core and the official name of a standard are fine."""
    refuse_open_source_claims(text, ("clocks", "open-source-vulnerability"))


@pytest.mark.parametrize(
    "manifest",
    [
        b"",
        b"\xff",
        b"not toml",
        b"project = 1",
        b'[project]\nname = "demo"\n',
        b'[project]\nlicense = {text = "LicenseRef-Demo"}\n',
        b'[project]\nlicense = "LicenseRef-../../x"\n',
        b'[project]\nlicense = "Apache-2.0"\n',
    ],
)
def test_a_manifest_without_an_own_licence_asks_for_no_text(manifest: bytes) -> None:
    """A malformed manifest is left to the generator, which refuses it when it reads it."""
    assert declared_licence_texts(manifest) == frozenset()


@pytest.mark.parametrize(("visibility", "read"), [("public", {TEXT}), ("private", set())])
@pytest.mark.parametrize("table", ["project", "package"])
def test_only_a_public_document_needs_the_text_of_an_own_licence(
    visibility: str, read: set[str], table: str
) -> None:
    """A private repository may lack the text, so nothing asks its commit for the file."""
    manifest = f'[{table}]\nlicense = "{NAME}"\n'.encode()
    paths = declared_paths(
        {"visibility": visibility},
        pylock=False,
        manifest=manifest if table == "project" else b"",
        cargo=manifest if table == "package" else None,
    )
    assert {path for path in paths if path.startswith("LICENSES/LicenseRef-")} == read


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_public_licence_skips_only_the_replaceable_standards_section(newline: str) -> None:
    """Keep official names in the generated block and check the prose on either side."""
    section = newline.join(
        [
            "<!-- standards:start -->",
            "## Standards",
            "",
            "[Open Source Project Security Baseline](COMPLIANCE.md)",
            "<!-- standards:end -->",
            "",
            "<!-- logo-block:start -->",
            "![Brand](brand.jpg)",
            "<!-- logo-block:end -->",
            "",
        ]
    )
    refuse_open_source_claims(section, ())
    mark = "<!-- tier0v2:hand-written pending-regeneration -->" + newline
    refuse_open_source_claims(section.replace("## Standards", mark + "## Standards"), ())
    for text in ("Demo is open source." + newline + section, section + "Demo is open source."):
        with pytest.raises(ValueError, match="calls the project open source"):
            refuse_open_source_claims(text, ())
    with pytest.raises(ValueError, match="ambiguous standards markers"):
        refuse_open_source_claims(section.replace("## Standards", "## Other"), ())
    with pytest.raises(ValueError, match="ambiguous README markers"):
        refuse_open_source_claims(section + section, ())
