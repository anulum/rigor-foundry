# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Go workspace (go.work) reading witnesses
"""Witness go.work reading on the file Go 1.27.4 wrote, and on recorded edits of it.

See go-1.27.4-work/GENERATED_BY.txt. Every refused case is one recorded edit of the clean
go.work, written out in the test using it.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from lockfile_repository_support import fixture_text

from rigor_foundry.lockfile_gowork import GoWork, GoWorkMember, parse_go_work
from rigor_foundry.lockfile_model import LockfileRefusal

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "lockfiles"
WORK = FIXTURES / "go-1.27.4-work"
REPLACE = "replace github.com/pkg/errors => github.com/pkg/errors v0.8.1\n"


def _work() -> str:
    """Return the clean go.work's text."""
    return fixture_text(WORK / "go.work.gz")


def _edit(old: str, new: str) -> str:
    """Return the clean go.work with exactly one recorded edit."""
    text = _work()
    assert text.count(old) == 1, old
    return text.replace(old, new)


def test_the_real_go_work_names_two_members_and_one_version_less_replacement() -> None:
    """``use`` is read as a block, ``replace`` with no version on its left applies to every one."""
    work = parse_go_work(_work(), "")
    assert work.members == (GoWorkMember("./a", 4), GoWorkMember("./b", 5))
    [replacement] = work.replacements
    assert (
        replacement.path,
        replacement.version,
        replacement.target,
        replacement.target_version,
        replacement.line,
    ) == ("github.com/pkg/errors", None, "github.com/pkg/errors", "v0.8.1", 8)
    assert work.member_directories("") == ("a", "b")
    assert work.member_directories("ws") == ("ws/a", "ws/b")


def test_member_directories_keep_an_absolute_member_and_normalise_the_rest() -> None:
    """A member outside the repository keeps a leading ``..`` or ``/`` for the caller to refuse."""
    work = GoWork(
        (GoWorkMember("/abs/m", 1), GoWorkMember("../up", 2), GoWorkMember("./x/../y", 3)), ()
    )
    assert work.member_directories("ws") == ("/abs/m", "up", "ws/y")
    assert work.member_directories("") == ("/abs/m", "../up", "y")


@pytest.mark.parametrize(
    "text",
    [
        "go 1.27.4\ntoolchain go1.27.4\n\nuse ./a\n",
        "go 1.27.4\n\ngodebug (\n\tdefault=go1.21\n)\n\nuse ./a\n",
        "go 1.27.4\n\ngodebug panicnil=1\n\nuse ./a\n",
        'go 1.27.4\n\nuse "./a"\n',
        "// comment\ngo 1.27.4\n\nuse ./a // the only member\n",
    ],
)
def test_go_toolchain_and_godebug_are_accepted_and_not_read(text: str) -> None:
    """They do not affect the sums, so only their grammar is accepted.

    Parameters
    ----------
    text : str
        A go.work with one member and one of the directives Go accepts but this rule ignores.
    """
    work = parse_go_work(text, "")
    assert [member.directory for member in work.members] == ["./a"]
    assert work.replacements == ()


@pytest.mark.parametrize(
    ("old", "new"),
    [
        # A directive ``ParseWork`` does not know, including go.mod's own.
        ("go 1.27.4\n", "module example.com/w\n"),
        ("go 1.27.4\n", "require github.com/pkg/errors v0.9.1\n"),
        ("go 1.27.4\n", "exclude github.com/pkg/errors v0.9.1\n"),
        # A block of a directive that takes none, and a block left open.
        ("go 1.27.4\n", "toolchain (\n\tgo1.27.4\n)\n"),
        ("\t./b\n)\n", "\t./b\n"),
        # A malformed use or replace.
        ("\t./b\n", "\t./b ./c\n"),
        ("use (\n\t./a\n\t./b\n)\n", "use\n"),
        (REPLACE, "replace github.com/pkg/errors github.com/pkg/errors v0.8.1\n"),
        (REPLACE, "replace github.com/pkg/errors => github.com/pkg/errors\n"),
        (REPLACE, "replace github.com/pkg/errors => ./errors v0.8.1\n"),
        ("\t./b\n", "\t./b [\n"),
        # Punctuation as the only argument, which Go's lexer refuses on its own.
        ("\t./b\n", "\t[\n"),
        # The same member twice, written alike or as the same directory.
        ("\t./b\n", "\t./a\n"),
        ("\t./b\n", "\ta\n"),
        ("\t./b\n", "\t./x/../a\n"),
    ],
)
def test_go_refuses_these_go_work_files_and_so_does_the_rule(old: str, new: str) -> None:
    """Each edit is one Go 1.27.4's ``ParseWork`` or ``LoadWorkFile`` refuses.

    Parameters
    ----------
    old : str
        The clean text replaced.
    new : str
        The recorded edit.
    """
    with pytest.raises(LockfileRefusal) as refused:
        parse_go_work(_edit(old, new), "")
    assert (refused.value.reason, refused.value.detail) == ("unparseable", None)


def test_two_targets_for_one_module_version_conflict_and_a_repeat_is_accepted() -> None:
    """Go refuses two different replacements of one module version; an identical repeat is one."""
    with pytest.raises(LockfileRefusal) as refused:
        parse_go_work(_edit(REPLACE, REPLACE + "replace github.com/pkg/errors => ./errors\n"), "")
    assert refused.value.reason == "conflicting-entries"
    repeated = parse_go_work(_edit(REPLACE, REPLACE + REPLACE), "")
    assert [item.line for item in repeated.replacements] == [8, 9]


def test_a_versioned_and_a_version_less_replacement_are_different_keys() -> None:
    """Go applies the versioned one to its version and the version-less one to the rest."""
    versioned = "replace github.com/pkg/errors v0.9.1 => github.com/pkg/errors v0.8.2\n"
    work = parse_go_work(_edit(REPLACE, REPLACE + versioned), "")
    assert [(item.version, item.target_version) for item in work.replacements] == [
        (None, "v0.8.1"),
        ("v0.9.1", "v0.8.2"),
    ]
