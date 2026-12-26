# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the rows whose captured fact nobody read
"""Leave facts out of a snapshot and require ``check`` where a row depends on them."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Final

import pytest
from tier0_release_support import committed_repository, git_runner

from rigor_foundry.settings_snapshot import TIER0_SNAPSHOT_SCHEMA
from rigor_foundry.tier0_audit import parse_snapshot_facts
from rigor_foundry.tier0_repository import (
    RepoKind,
    Tier0Snapshot,
    read_committed_tree,
)
from rigor_foundry.tier0_rules_f import evaluate_foundation_rows
from rigor_foundry.tier0_rules_p import evaluate_publication_rows
from rigor_foundry.tier0_rules_r import evaluate_release_rows
from rigor_foundry.tier0_view import all_hold, build_view, when_read

_FILES: Final = {
    ".github/workflows/release.yml": (
        "jobs: {a: {steps: [{uses: ossf/scorecard-action@0}, {uses: anchore/sbom-action@0},"
        " {uses: pypa/gh-action-pypi-publish@0}, {run: git push origin refs/heads/metrics}]}}\n"
    ),
    "Makefile": "check:\n\trigor vuln-timeline\n",
    "README.md": "https://pypi.org/project/x https://pepy.tech/x\n",
    "pyproject.toml": 'Compliance = "u"\nPractices = "u"\n',
}
_REMOTE: Final[Mapping[str, object]] = {
    "present": True,
    "visibility": "public",
    "has_pages": True,
    "homepage": "https://example.invalid/",
    "discussions": True,
    "secret_scanning": True,
    "push_protection": True,
    "branches": ["gh-pages", "main", "metrics"],
    "checks": ["gate"],
    "linear": True,
    "pypi_reviewer": True,
    "pvr": True,
    "codeql_default": True,
    "tag_verified": "true",
    "topics": ["assurance"],
}
_TAG: Final = ("v1.0.0",)


def _rows(
    root: Path,
    remote: Mapping[str, object],
    *,
    files: Mapping[str, str] = _FILES,
    tags: tuple[str, ...] = _TAG,
    **published: object,
) -> dict[str, str]:
    """Return the rows of a repository under a stored snapshot with these facts."""
    document = {"schema_version": TIER0_SNAPSHOT_SCHEMA, "remote": dict(remote), **published}
    facts, on_pypi = parse_snapshot_facts(document)
    committed_repository(root, dict(files))
    view = build_view(
        read_committed_tree(git_runner(), root.name, root, RepoKind.FLAGSHIP),
        Tier0Snapshot(remote=facts, pypi_published=on_pypi, release_tags=tags),
    )
    return (
        evaluate_foundation_rows(view)
        | evaluate_publication_rows(view)
        | evaluate_release_rows(view)
    )


@pytest.mark.parametrize(
    ("fact", "off", "rows"),
    [
        ("has_pages", False, ("P01",)),
        ("homepage", "", ("P01",)),
        ("branches", ["feature"], ("P01", "F11", "R06")),
        ("checks", [], ("P02",)),
        ("secret_scanning", False, ("P02",)),
        ("push_protection", False, ("P02",)),
        ("pvr", False, ("P02",)),
        ("discussions", False, ("P02",)),
        ("codeql_default", False, ("F07",)),
        ("linear", False, ("F30",)),
        ("tag_verified", "false", ("R04",)),
        ("pypi_reviewer", False, ("R16",)),
        ("topics", [], ("P14",)),
    ],
)
def test_a_setting_that_nobody_read_is_neither_met_nor_missing(
    tmp_path: Path, fact: str, off: object, rows: tuple[str, ...]
) -> None:
    """The rows of a setting are ``check`` without it and ``gap`` when it is switched off.

    Parameters
    ----------
    tmp_path : Path
        Holds the repositories.
    fact : str
        The setting that the snapshot leaves out.
    off : object
        Its value when the practice is missing.
    rows : tuple[str, ...]
        Every row that reads the setting.
    """
    whole = _rows(tmp_path / "whole", _REMOTE, pypi_published=True)
    without = {name: value for name, value in _REMOTE.items() if name != fact}
    unread = _rows(tmp_path / "unread", without, pypi_published=True)
    missing = _rows(tmp_path / "missing", {**_REMOTE, fact: off}, pypi_published=True)
    met = "check" if rows == ("P14",) else "y"
    assert {row: (whole[row], unread[row], missing[row]) for row in rows} == dict.fromkeys(
        rows, (met, "check", "gap")
    )
    assert {row for row in whole if whole[row] != unread[row]} == set(rows) - {"P14"}


def test_a_publication_that_nobody_looked_for_is_open(tmp_path: Path) -> None:
    """The rows about PyPI are ``check``, and never ``n/a``, when nobody looked there."""
    looked = _rows(tmp_path / "looked", _REMOTE, pypi_published=False)
    assert (looked["R05"], looked["R21"]) == ("gap", "n/a")
    unread = _rows(tmp_path / "unread", _REMOTE)
    assert (unread["R05"], unread["R21"]) == ("check", "check")


def test_without_a_tag_an_unread_publication_leaves_the_release_open(tmp_path: Path) -> None:
    """The release rows wait, and the timeline of released packages is ``check``."""
    unread = _rows(tmp_path / "unread", _REMOTE, tags=())
    assert unread["P13"] == "check"
    assert {status for row, status in unread.items() if row.startswith("R")} == {"pending"}
    looked = _rows(tmp_path / "looked", _REMOTE, tags=(), pypi_published=False)
    assert looked["P13"] == "n/a"


@pytest.mark.parametrize(
    ("row", "path", "word", "known"),
    [
        ("P01", "README.md", "", {"has_pages": False}),
        ("P02", "README.md", "", {"pvr": False}),
        ("P14", "pyproject.toml", "Practices", {}),
        ("F07", ".github/workflows/release.yml", "ossf/scorecard", {}),
        ("R05", "README.md", "pypi.org", {}),
        ("R06", "README.md", "pepy", {}),
    ],
)
def test_a_known_failure_decides_before_an_unread_fact(
    tmp_path: Path, row: str, path: str, word: str, known: dict[str, object]
) -> None:
    """A row whose other condition fails stays a ``gap``, whatever the unread fact is.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    row : str
        The row.
    path : str
        The file that shows another part of the row.
    word : str
        What that file no longer holds; nothing when a setting fails.
    known : dict[str, object]
        The only settings that were read, beside the visibility.
    """
    files = {**_FILES, path: _FILES[path].replace(word, "x") if word else _FILES[path]}
    remote = {"present": True, "visibility": "public", **known}
    assert _rows(tmp_path / "failed", remote, files=files)[row] == "gap"


def test_facts_are_joined_without_guessing_the_unread_ones() -> None:
    """One failure decides, and otherwise one unread fact leaves the answer open."""
    assert all_hold() is all_hold(True, True) is True
    assert all_hold(None, False) is all_hold(False, None) is False
    assert all_hold(True, None) is all_hold(None, True) is None
    assert when_read(None, bool) is None
    assert (when_read((), bool), when_read(("x",), bool)) == (False, True)
