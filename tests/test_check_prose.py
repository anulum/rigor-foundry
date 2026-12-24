# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the check of the wording
"""Run the pinned Vale over real repositories."""

from __future__ import annotations

from pathlib import Path

import pytest
from repository_audit_git_repository import GitRepository

from tools.check_prose import main, prose_reports
from tools.lint_executables import VALE, default_path

_VALE = default_path(VALE)
_NOTICE = "a comment that switches Vale off is not accepted"


def _repository(path: Path, **files: str) -> Path:
    """Commit the files, named by path, and return the repository."""
    repository = GitRepository.create(path)
    for name, text in files.items():
        repository.write_text(name, text)
    repository.commit()
    return repository.root


def test_the_pages_of_this_repository_are_accepted() -> None:
    """No page here holds a phrase of the rule."""
    assert prose_reports(_VALE) == ()


@pytest.mark.parametrize(
    ("name", "text", "reports"),
    [
        ("a.md", "# A\n\nThis shows it.\n", ()),
        ("a.md", "# A\n\n`robust`\n\n```\nin order to\n```\n", ()),
        ("a.md", "# A\n\nThis is in\norder to show it.\n", ("a.md:3:9:", "in\norder to")),
        ("docs/+a b[1].md", "# A\n\n- Robust\n", ("docs/+a b[1].md:3:3:", "'Robust'")),
        ("a.md", "# A\n\n<!-- vale off -->\n\nrobust\n", (_NOTICE,)),
        ("a.md", "# A\n\n<!--\nVale House.PlainLanguage = NO -->\n\nrobust\n", (_NOTICE,)),
        ("a.txt", "in order to\n", ("no Markdown page was found to check",)),
    ],
)
def test_a_phrase_that_says_nothing_is_named_with_its_place(
    tmp_path: Path, name: str, text: str, reports: tuple[str, ...]
) -> None:
    """A phrase in the text is found, one in code is not, and no comment hides one.

    Parameters
    ----------
    tmp_path : Path
        Where the repository is.
    name : str
        The file's name.
    text : str
        Its text.
    reports : tuple[str, ...]
        What the reports say; empty for an accepted page.
    """
    found = "\n".join(prose_reports(_VALE, _repository(tmp_path / "pages", **{name: text})))
    assert bool(found) == bool(reports)
    for report in reports:
        assert report.replace("\n", " ") in found


def test_nothing_beside_a_page_lowers_the_check(tmp_path: Path) -> None:
    """Settings in the checked repository have no effect."""
    settings = "[*.md]\nBasedOnStyles =\n"
    root = _repository(tmp_path / "near", **{"a.md": "# A\n\nrobust\n", ".vale.ini": settings})
    (report,) = prose_reports(_VALE, root)
    assert report.startswith("a.md:3:1:House.PlainLanguage:")


def test_the_command_reports_the_phrase_and_refuses_another_vale(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The command ends with 1 for a finding, another executable and no repository.

    Parameters
    ----------
    tmp_path : Path
        Where the repositories are.
    capsys : pytest.CaptureFixture[str]
        Captures the messages.
    """
    good = _repository(tmp_path / "good", **{"a.md": "# A\n"})
    assert main(["--root", str(good)]) == 0
    assert capsys.readouterr().out == "The wording of every Markdown page is accepted\n"
    bad = _repository(tmp_path / "bad", **{"a.md": "# Comprehensive\n"})
    assert main(["--root", str(bad)]) == 1
    assert capsys.readouterr().err.startswith("a.md:1:3:House.PlainLanguage:")
    other = tmp_path / "vale"
    other.write_bytes(b"#!/bin/sh\n")
    assert main(["--root", str(good), "--vale", str(other)]) == 1
    assert "pinned" in capsys.readouterr().err
    (tmp_path / "plain").mkdir()
    assert main(["--root", str(tmp_path / "plain")]) == 1
    assert "not a git repository" in capsys.readouterr().err
