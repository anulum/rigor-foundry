# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — committed-tree history reads: object types, ancestry, changes, lines
"""Read object types, ancestry, changed files and matching lines from real repositories."""

from __future__ import annotations

from functools import cache
from pathlib import Path

import pytest
from repository_audit_git_repository import GitRepository

from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.tier0_repository import (
    CommittedTree,
    RepoKind,
    RepositoryError,
    read_committed_tree,
)


@cache
def _runner() -> GitRunner:
    """Return one attested Git runner."""
    return GitRunner()


def _tree(repository: GitRepository, revision: str | None = None) -> CommittedTree:
    """Return the repository's committed tree at ``revision``, or at its head."""
    return read_committed_tree(
        _runner(), "demo", repository.root, RepoKind.FLAGSHIP, revision=revision
    )


def test_an_annotated_tag_is_its_own_object_never_the_commit_it_points_to(
    tmp_path: Path,
) -> None:
    """Name a tag object as a tag, its commit as a commit, and anything else as nothing."""
    repository = GitRepository.create(tmp_path / "demo")
    repository.write_text("a.py", "a\n")
    commit = repository.commit()
    repository.git_command("tag", "-a", "v1.0.0", "-m", "release")
    tag = repository.git_command("rev-parse", "v1.0.0").stdout.strip()
    tree = _tree(repository)
    assert tag != commit
    assert tree.object_type(commit) == "commit"
    assert tree.object_type(tag) == "tag"
    assert tree.contains_commit(tag)
    assert tree.object_type("0" * 40) == ""
    assert tree.object_type("v1.0.0") == ""
    assert tree.object_type(commit.upper()) == ""


def test_ancestry_is_read_between_held_commits_only(tmp_path: Path) -> None:
    """Answer ancestry both ways and refuse a malformed or unknown commit."""
    repository = GitRepository.create(tmp_path / "demo")
    repository.write_text("a.py", "a\n")
    first = repository.commit()
    repository.write_text("a.py", "b\n")
    second = repository.commit()
    tree = _tree(repository)
    assert tree.is_ancestor(first, second)
    assert tree.is_ancestor(second, second)
    assert not tree.is_ancestor(second, first)
    with pytest.raises(RepositoryError, match="full commit ids"):
        tree.is_ancestor("main", second)
    with pytest.raises(RepositoryError, match="merge-base failed"):
        tree.is_ancestor("0" * 40, second)


def test_changed_files_are_regular_files_with_renames_as_additions(tmp_path: Path) -> None:
    """Count additions, edits, moves, copies, mode and type changes; leave out the rest."""
    repository = GitRepository.create(tmp_path / "demo")
    repository.write_text("kept.py", "kept\n")
    repository.write_text("edited.py", "one\n")
    repository.write_text("moved.py", "a long enough body to be found as a rename\n" * 4)
    repository.write_text("copied.py", "a long enough body to be found as a copy\n" * 4)
    repository.write_text("deleted.py", "gone\n")
    repository.write_text("script.sh", "echo\n")
    repository.symlink("becomes-file", "kept.py")
    base = repository.commit()
    repository.write_text("edited.py", "two\n")
    (repository.root / "moved.py").rename(repository.root / "renamed.py")
    repository.write_text("copy-of-copied.py", "a long enough body to be found as a copy\n" * 4)
    (repository.root / "deleted.py").unlink()
    (repository.root / "script.sh").chmod(0o755)
    (repository.root / "becomes-file").unlink()
    repository.write_text("becomes-file", "now a file\n")
    repository.symlink("new-link", "kept.py")
    repository.git_command("update-index", "--add", "--cacheinfo", f"160000,{base},vendored")
    repository.commit()
    tree = _tree(repository)
    assert tree.changed_files(base) == (
        "becomes-file",
        "copy-of-copied.py",
        "edited.py",
        "renamed.py",
        "script.sh",
    )
    assert tree.changed_files(tree.revision) == ()


def test_changed_files_need_two_commits(tmp_path: Path) -> None:
    """Refuse a malformed base, and any comparison from an unborn head."""
    repository = GitRepository.create(tmp_path / "demo")
    repository.write_text("a.py", "a\n")
    commit = repository.commit()
    with pytest.raises(RepositoryError, match="between two commits"):
        _tree(repository).changed_files("main")
    unborn = GitRepository.create(tmp_path / "unborn")
    with pytest.raises(RepositoryError, match="between two commits"):
        _tree(unborn).changed_files(commit)


def test_matching_lines_keep_exact_paths_numbers_and_text(tmp_path: Path) -> None:
    """Report every matching line, whatever the path holds, binary content included."""
    repository = GitRepository.create(tmp_path / "demo")
    repository.write_text("odd: name.py", "# first\n# marker one\n")
    repository.write_text("line\nbreak.py", "# marker two: with a colon\n")
    repository.write_bytes("binary.dat", b"marker\0binary\n")
    repository.write_text("plain.txt", "nothing\n")
    repository.commit()
    tree = _tree(repository)
    assert tree.matching_lines("marker") == (
        ("binary.dat", 1, "marker\0binary"),
        ("line\nbreak.py", 1, "# marker two: with a colon"),
        ("odd: name.py", 2, "# marker one"),
    )
    assert tree.matching_lines("absent") == ()
    with pytest.raises(RepositoryError, match="git grep failed"):
        tree.matching_lines("(")


def test_attributes_outside_the_commit_cannot_hide_a_line(tmp_path: Path) -> None:
    """Read committed bytes as text despite worktree and local attributes marking them binary."""
    repository = GitRepository.create(tmp_path / "demo")
    repository.write_text("a.py", "# marker a\n")
    repository.write_text("b.py", "# marker b\n")
    repository.commit()
    repository.write_text(".gitattributes", "a.py binary\n")
    repository.write_text(".git/info/attributes", "b.py -diff -text\n")
    assert _tree(repository).matching_lines("marker") == (
        ("a.py", 1, "# marker a"),
        ("b.py", 1, "# marker b"),
    )


def test_local_grafts_make_ancestry_unreadable(tmp_path: Path) -> None:
    """Refuse ancestry where a graft could give the tip an unrelated parent."""
    repository = GitRepository.create(tmp_path / "demo")
    repository.write_text("a.py", "a\n")
    tip = repository.commit()
    repository.git_command("checkout", "-q", "--orphan", "other")
    repository.write_text("b.py", "b\n")
    unrelated = repository.commit()
    repository.git_command("checkout", "-q", "main")
    repository.git_command("commit-graph", "write", "--reachable")
    tree = _tree(repository)
    assert not tree.is_ancestor(unrelated, tip)
    repository.write_text(".git/info/grafts", f"{tip} {unrelated}\n")
    with pytest.raises(RepositoryError, match="local grafts"):
        tree.is_ancestor(unrelated, tip)


def test_a_committed_binary_attribute_cannot_hide_a_line(tmp_path: Path) -> None:
    """Read a file as text even when the commit's own attributes call it binary."""
    repository = GitRepository.create(tmp_path / "demo")
    repository.write_text(".gitattributes", "a.py binary\n")
    repository.write_text("a.py", "# marker a\n")
    repository.commit()
    assert _tree(repository).matching_lines("marker") == (("a.py", 1, "# marker a"),)


def test_a_shallow_clone_cannot_rule_an_ancestor_out(tmp_path: Path) -> None:
    """Answer yes within the boundary and refuse a no that the boundary could cause."""
    origin = GitRepository.create(tmp_path / "origin")
    origin.write_text("a.py", "a\n")
    first = origin.commit()
    origin.git_command("tag", "first")
    origin.write_text("a.py", "b\n")
    second = origin.commit()
    origin.write_text("a.py", "c\n")
    tip = origin.commit()
    origin.git_command(
        "clone", "-q", "--depth", "2", f"file://{origin.root}", str(tmp_path / "shallow")
    )
    shallow = GitRepository(root=tmp_path / "shallow", git=origin.git)
    shallow.git_command("fetch", "-q", "--depth", "1", "origin", "tag", "first")
    tree = read_committed_tree(_runner(), "demo", tmp_path / "shallow", RepoKind.FLAGSHIP)
    assert tree.revision == tip
    assert tree.object_type(first) == "commit"
    assert tree.is_ancestor(second, tip)
    with pytest.raises(RepositoryError, match="shallow clone"):
        tree.is_ancestor(first, tip)


def test_an_unborn_head_has_no_matching_lines(tmp_path: Path) -> None:
    """Read no lines where no commit exists."""
    repository = GitRepository.create(tmp_path / "demo")
    assert _tree(repository).matching_lines("anything") == ()
