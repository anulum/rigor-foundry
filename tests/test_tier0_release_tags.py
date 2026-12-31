# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of release tags of another history
"""Audit repositories that started again and still hold the tags of the history before."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from repository_audit_git_repository import GitRepository
from standards_support import TIER0_PROFILE_BYTES, TIER0_PROFILE_SHA256

from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.tier0_audit import audit_repository
from rigor_foundry.tier0_baseline import compare_with_baseline, parse_tier0_baseline
from rigor_foundry.tier0_profile import parse_tier0_profile
from rigor_foundry.tier0_release_tags import unrelated_release_tags
from rigor_foundry.tier0_repository import (
    CommittedTree,
    RemoteFacts,
    RepoKind,
    read_committed_tree,
)
from rigor_foundry.tier0_result import Tier0Result


def _tree(root: Path, revision: str | None = None) -> CommittedTree:
    """Return a commit of the repository, its ``HEAD`` unless another is given."""
    return read_committed_tree(GitRunner(), root.name, root, RepoKind.MEMBER, revision=revision)


def _audit(root: Path, **facts: Any) -> Tier0Result:
    """Audit the repository with these facts about its mirror."""
    profile = parse_tier0_profile(TIER0_PROFILE_BYTES, expected_sha256=TIER0_PROFILE_SHA256)
    return audit_repository(profile, _tree(root), remote=RemoteFacts(**facts))


def _released(root: Path) -> GitRepository:
    """Return a repository with one commit and the tag of its release."""
    repository = GitRepository.create(root)
    repository.write_text("README.md", "# Before\n")
    repository.commit()
    repository.git_command("tag", "--annotate", "--message", "release", "v0.2.0")
    return repository


def _start_again(repository: GitRepository) -> None:
    """Make a new first commit; another text keeps it from being the same commit once more."""
    repository.git_command("checkout", "--orphan", "again")
    repository.write_text("README.md", "# After\n")
    repository.commit()


def _started_again(root: Path) -> GitRepository:
    """Return that repository after it started again from a new first commit."""
    repository = _released(root)
    _start_again(repository)
    return repository


def test_the_tag_of_another_history_makes_no_release(tmp_path: Path) -> None:
    """The release rows wait for a release of the audited history, and the result names the tag.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    repository = _released(tmp_path / "demo")
    before = _audit(repository.root)
    assert before.unrelated_release_tags == ()
    assert before.status("R13") != "pending"
    _start_again(repository)
    after = _audit(repository.root)
    assert after.unrelated_release_tags == ("v0.2.0",)
    assert {status for row, status in after.cells if row[0] == "R"} == {"pending"}
    report = compare_with_baseline(parse_tier0_baseline(before.to_dict()), after).report()
    assert "release tags of another history did not count: v0.2.0\n" in report
    repository.git_command("tag", "v0.3.0")
    released = _audit(repository.root)
    assert released.unrelated_release_tags == ("v0.2.0",)
    assert released.status("R13") != "pending"


@pytest.mark.parametrize(
    ("files", "started"), [(None, False), ((), False), (("demo-0.2.0.tar.gz",), True)]
)
def test_files_of_a_release_on_the_mirror_start_the_release_rows(
    tmp_path: Path, files: tuple[str, ...] | None, started: bool
) -> None:
    """A repository that started again can have its older releases on the mirror.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    files : tuple[str, ...] | None
        The files of the newest release on the mirror, ``None`` when nobody looked.
    started : bool
        Whether the release rows are asked.
    """
    root = _started_again(tmp_path / "demo").root
    result = _audit(root, present=True, visibility="public", release_files=files)
    assert (result.status("R13") != "pending") is started


def test_a_tag_that_shares_a_commit_counts(tmp_path: Path) -> None:
    """A release branch and a later commit have the first commit in common with the audited one.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    repository = _released(tmp_path / "demo")
    first = repository.git_command("rev-parse", "HEAD").stdout.strip()
    repository.git_command("checkout", "-b", "release")
    repository.write_text("notes.md", "# Notes\n")
    repository.commit()
    repository.git_command("tag", "v0.2.1")
    repository.git_command("checkout", "main")
    repository.write_text("later.md", "# Later\n")
    repository.commit()
    repository.git_command("tag", "v0.3.0")
    assert unrelated_release_tags(_tree(repository.root)) == ()
    assert unrelated_release_tags(_tree(repository.root, first)) == ()


def test_a_tag_on_no_commit_is_not_called_another_history(tmp_path: Path) -> None:
    """A tag of a file has no history that could be another one.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    repository = _started_again(tmp_path / "demo")
    repository.git_command("tag", "v9", "HEAD:README.md")
    assert unrelated_release_tags(_tree(repository.root)) == ("v0.2.0",)


def test_a_history_that_cannot_be_read_rules_no_tag_out(tmp_path: Path) -> None:
    """A shallow clone lacks the first commits, and local grafts rewrite the parents.

    Parameters
    ----------
    tmp_path : Path
        Holds the repositories.
    """
    repository = _started_again(tmp_path / "demo")
    clone = tmp_path / "clone"
    options = ("--quiet", "--depth", "1", "--no-single-branch")
    repository.git_command("clone", *options, repository.root.as_uri(), str(clone))
    assert tuple(_tree(clone).release_tags()) == ("v0.2.0",)
    assert unrelated_release_tags(_tree(clone)) == ()
    (repository.root / ".git/info/grafts").write_text("", encoding="utf-8")
    assert unrelated_release_tags(_tree(repository.root)) == ()


def test_a_repository_without_a_commit_rules_no_tag_out(tmp_path: Path) -> None:
    """Before the first commit there is no history to compare with.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    repository = _released(tmp_path / "demo")
    repository.git_command("checkout", "--orphan", "again")
    assert unrelated_release_tags(_tree(repository.root)) == ()
