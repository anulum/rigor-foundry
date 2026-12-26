# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tests of the description of the files of a release
"""Describe real release folders, and refuse what does not fit."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from tools.build_release_crate import (
    CONTEXT,
    DESCRIPTOR,
    DOCUMENT,
    SPECIFICATION,
    CrateError,
    main,
    release_crate,
)

MOMENT = datetime(2026, 12, 21, 22, 17, 22, tzinfo=timezone(timedelta(hours=1)))
REPOSITORY = "example/rigor"
DOWNLOAD = "https://github.com/example/rigor/releases/download/v1.2.3/"
PAGE = "https://github.com/example/rigor/releases/tag/v1.2.3"
ADVISORY = "rigor-foundry-ghsa-2345-6789-cfgh.json"
RELEASE = (
    "SOURCE_COMMIT",
    "rigor-foundry-cle.json",
    "rigor-foundry-vex.cdx.json",
    "rigor-foundry.cdx.json",
    "rigor_foundry-1.2.3-py3-none-any.whl",
    "rigor_foundry-1.2.3.tar.gz",
)


def _release(tmp_path: Path, *more: str) -> Path:
    """Write the files that the release build has made by then, and the named ones."""
    folder = tmp_path / "release"
    folder.mkdir()
    for name in (*RELEASE, "SHA256SUMS", *more):
        (folder / name).write_text(f"content of {name}\n", encoding="utf-8")
    return folder


def _links(value: object) -> list[str]:
    """Return every identifier to which a value links."""
    if isinstance(value, dict):
        return [value["@id"]] if set(value) == {"@id"} else []
    return [one for part in value for one in _links(part)] if isinstance(value, list) else []


def _sound(document: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Check what the standard requires of every document and return its entities."""
    graph = document["@graph"]
    entities: dict[str, dict[str, Any]] = {entity["@id"]: entity for entity in graph}
    assert len(entities) == len(graph)
    assert document["@context"] == CONTEXT
    assert entities[DESCRIPTOR]["conformsTo"] == {"@id": SPECIFICATION}
    assert entities[DESCRIPTOR]["about"] == {"@id": PAGE}
    assert entities[PAGE]["@type"] == "Dataset"
    assert {"name", "description", "datePublished", "license"} <= set(entities[PAGE])
    for identifier, entity in entities.items():
        linked = [one for value in entity.values() for one in _links(value)]
        assert set(linked) <= {*entities, SPECIFICATION}, identifier
    files = {name for name, entity in entities.items() if entity["@type"] == "File"}
    assert files == set(_links(entities[PAGE]["hasPart"]))
    return entities


def test_a_release_is_described_under_its_download_addresses(tmp_path: Path) -> None:
    """Every file but the list of digests is there with its size, digest and meaning."""
    folder = _release(tmp_path, ADVISORY, DOCUMENT)
    entities = _sound(release_crate(folder, "1.2.3", REPOSITORY, MOMENT))
    assert _links(entities[PAGE]["hasPart"]) == [
        DOWNLOAD + name for name in sorted((*RELEASE, ADVISORY))
    ]
    wheel = entities[DOWNLOAD + "rigor_foundry-1.2.3-py3-none-any.whl"]
    content = (folder / wheel["name"]).read_bytes()
    assert wheel["encodingFormat"] == "application/zip"
    assert wheel["contentSize"] == str(len(content))
    assert wheel["sha256"] == hashlib.sha256(content).hexdigest()
    assert "CSAF 2.0" in entities[DOWNLOAD + ADVISORY]["description"]
    assert "bill of materials" in entities[DOWNLOAD + "rigor-foundry.cdx.json"]["description"]
    assert {entities[PAGE]["datePublished"], wheel["sdDatePublished"]} == {"2026-12-21T21:17:22Z"}
    assert (entities[PAGE]["name"], entities[PAGE]["version"]) == ("RigorFoundry v1.2.3", "1.2.3")


def test_the_address_of_a_file_is_a_valid_one(tmp_path: Path) -> None:
    """A sign with a meaning of its own in an address is escaped there and not in the name."""
    folder = _release(tmp_path)
    name = "rigor_foundry-1.2.3+local-py3-none-any.whl"
    (folder / "rigor_foundry-1.2.3-py3-none-any.whl").rename(folder / name)
    entities = _sound(release_crate(folder, "1.2.3", REPOSITORY, MOMENT))
    assert entities[DOWNLOAD + name.replace("+", "%2B")]["name"] == name


def test_both_licences_of_the_package_are_named(tmp_path: Path) -> None:
    """The document says the same as the licence expression of ``pyproject.toml``."""
    entities = _sound(release_crate(_release(tmp_path), "1.2.3", REPOSITORY, MOMENT))
    assert _links(entities[PAGE]["license"]) == [
        "https://spdx.org/licenses/Apache-2.0",
        "https://spdx.org/licenses/AGPL-3.0-or-later",
    ]


@pytest.mark.parametrize("name", RELEASE)
def test_a_release_without_one_of_its_files_is_refused(tmp_path: Path, name: str) -> None:
    """No file of a release may be missing without a word."""
    folder = _release(tmp_path)
    (folder / name).unlink()
    with pytest.raises(CrateError, match="has 0 files"):
        release_crate(folder, "1.2.3", REPOSITORY, MOMENT)


@pytest.mark.parametrize(
    ("name", "reason"),
    [
        ("rigor_foundry-1.2.4.tar.gz", "has 2 files"),
        ("notes.txt", r"without a description: notes\.txt"),
        ("notes.json", r"without a description: notes\.json"),
        ("source_commit", "without a description: source_commit"),
    ],
)
def test_a_second_or_an_unknown_file_is_refused(tmp_path: Path, name: str, reason: str) -> None:
    """What the release build does not make has no place among its files."""
    with pytest.raises(CrateError, match=reason):
        release_crate(_release(tmp_path, name), "1.2.3", REPOSITORY, MOMENT)


@pytest.mark.parametrize(
    ("version", "repository", "moment", "reason"),
    [
        ("1.2", REPOSITORY, MOMENT, "is not X.Y.Z"),
        ("v1.2.3", REPOSITORY, MOMENT, "is not X.Y.Z"),
        ("1.2.3rc1", REPOSITORY, MOMENT, "is not X.Y.Z"),
        ("1.2.3", "rigor", MOMENT, "is not owner/name"),
        ("1.2.3", "example/rigor/more", MOMENT, "is not owner/name"),
        ("1.2.3", REPOSITORY, MOMENT.replace(tzinfo=None), "no time zone"),
    ],
)
def test_a_malformed_release_is_refused(
    tmp_path: Path, version: str, repository: str, moment: datetime, reason: str
) -> None:
    """The addresses are made from these values, so none of them may be a guess."""
    with pytest.raises(CrateError, match=reason):
        release_crate(_release(tmp_path), version, repository, moment)


def test_the_command_writes_the_description_beside_the_files(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A second run gives the same bytes; a refused one writes nothing."""
    folder = _release(tmp_path)
    command = ["--directory", str(folder), "--version", "1.2.3", "--repository", REPOSITORY]
    assert main([*command, "--timestamp", "yesterday"]) == 1
    assert "release description refused:" in capsys.readouterr().err
    assert not (folder / DOCUMENT).exists()
    assert main([*command, "--timestamp", MOMENT.isoformat()]) == 0
    assert "RigorFoundry 1.2.3" in capsys.readouterr().out
    text = (folder / DOCUMENT).read_text(encoding="utf-8")
    assert json.loads(text) == release_crate(folder, "1.2.3", REPOSITORY, MOMENT.astimezone(UTC))
    assert "Miroslav Šotek" in text
    assert main([*command, "--timestamp", MOMENT.isoformat()]) == 0
    assert (folder / DOCUMENT).read_text(encoding="utf-8") == text


def test_a_folder_that_does_not_exist_is_reported(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The error of the file system reaches the reader as one line."""
    command = ["--directory", str(tmp_path / "none"), "--version", "1.2.3"]
    command += ["--repository", REPOSITORY, "--timestamp", MOMENT.isoformat()]
    assert main(command) == 1
    assert "No such file or directory" in capsys.readouterr().err
