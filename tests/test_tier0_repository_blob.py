# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — raw regular-file reads from a committed tree
"""Read the exact bytes of regular files at a commit, and refuse every other kind of entry."""

from __future__ import annotations

import shlex
from dataclasses import replace
from functools import cache
from pathlib import Path

import pytest
from repository_audit_git_repository import GitRepository

from rigor_foundry.git_provenance import GitRunner, GitTrustPolicy
from rigor_foundry.tier0_repository import (
    OversizedReadError,
    RepoKind,
    RepositoryError,
    read_committed_tree,
)

BINARY = bytes(range(256)) * 4 + b"\xff\xfe\x00 not UTF-8 \xc3\x28"


@cache
def _runner() -> GitRunner:
    """Return one attested Git runner."""
    return GitRunner()


def _repository(root: Path) -> GitRepository:
    """Commit a binary file, an empty file, a text file, a directory and a symbolic link."""
    repository = GitRepository.create(root)
    repository.write_bytes("assets/logo.bin", BINARY)
    repository.write_bytes("empty.txt", b"")
    repository.write_text("docs/guide.md", "# Guide\n")
    repository.symlink("link.md", "docs/guide.md")
    repository.commit()
    return repository


def test_regular_files_are_read_as_their_exact_bytes(tmp_path: Path) -> None:
    """Keep binary and invalid UTF-8 bytes, and tell an empty file from a missing one."""
    _repository(tmp_path / "demo")
    tree = read_committed_tree(_runner(), "demo", tmp_path / "demo", RepoKind.FLAGSHIP)
    assert tree.blob("assets/logo.bin") == BINARY
    assert tree.blob("empty.txt") == b""
    assert tree.blob("docs/guide.md") == b"# Guide\n"
    assert tree.blob("absent.txt") is None
    assert tree.blob("docs/absent.md") is None


@pytest.mark.parametrize(
    ("relative", "message"),
    [
        ("link.md", "mode 120000"),
        ("docs", "mode 040000"),
    ],
)
def test_links_and_directories_are_refused(tmp_path: Path, relative: str, message: str) -> None:
    """Refuse a symbolic link and a directory instead of reading what they point at."""
    _repository(tmp_path / "demo")
    tree = read_committed_tree(_runner(), "demo", tmp_path / "demo", RepoKind.FLAGSHIP)
    with pytest.raises(RepositoryError, match=message):
        tree.blob(relative)


def test_a_submodule_entry_is_refused(tmp_path: Path) -> None:
    """Refuse a gitlink, which names another repository's commit, not a file."""
    repository = _repository(tmp_path / "demo")
    repository.git_command(
        "update-index", "--add", "--cacheinfo", f"160000,{'1' * 40},vendor/dependency"
    )
    repository.git_command("commit", "-q", "-m", "test: add a submodule entry")
    tree = read_committed_tree(_runner(), "demo", tmp_path / "demo", RepoKind.FLAGSHIP)
    with pytest.raises(RepositoryError, match="mode 160000"):
        tree.blob("vendor/dependency")


@pytest.mark.parametrize(
    "relative",
    [
        "",
        "/docs/guide.md",
        "docs/../empty.txt",
        "./empty.txt",
        "docs//guide.md",
        "docs\\guide.md",
        "a\0b",
        "docs/",
    ],
)
def test_path_aliases_are_refused(tmp_path: Path, relative: str) -> None:
    """Refuse any path that is not one plain name per directory level."""
    _repository(tmp_path / "demo")
    tree = read_committed_tree(_runner(), "demo", tmp_path / "demo", RepoKind.FLAGSHIP)
    with pytest.raises(RepositoryError, match="not a plain repository path"):
        tree.blob(relative)


def test_the_read_stays_at_the_audited_revision(tmp_path: Path) -> None:
    """Read the bytes of the audited commit even after the head has moved on."""
    repository = _repository(tmp_path / "demo")
    audited = repository.git_command("rev-parse", "HEAD").stdout.strip()
    repository.write_text("docs/guide.md", "# Moved on\n")
    repository.commit("test: move the head")
    tree = read_committed_tree(
        _runner(), "demo", tmp_path / "demo", RepoKind.FLAGSHIP, revision=audited
    )
    assert tree.blob("docs/guide.md") == b"# Guide\n"


def test_an_unborn_head_has_no_files(tmp_path: Path) -> None:
    """Read nothing from a branch that has no commit yet."""
    GitRepository.create(tmp_path / "unborn")
    tree = read_committed_tree(_runner(), "unborn", tmp_path / "unborn", RepoKind.FLAGSHIP)
    assert tree.blob("README.md") is None


def test_a_name_with_glob_characters_is_read_literally(tmp_path: Path) -> None:
    """Read a file whose name holds glob characters as that one file, not as a pattern."""
    repository = GitRepository.create(tmp_path / "demo")
    repository.write_bytes("assets/a*b.bin", b"star")
    repository.write_bytes("assets/axb.bin", b"x")
    repository.commit()
    tree = read_committed_tree(_runner(), "demo", tmp_path / "demo", RepoKind.FLAGSHIP)
    assert tree.blob("assets/a*b.bin") == b"star"
    assert tree.blob("assets/a?b.bin") is None


def _before_git(folder: Path, body: str) -> GitRunner:
    """Put a program before the real Git that sees or changes what Git is asked for."""
    folder.mkdir()
    program = folder / "git"
    program.write_text(f'#!/bin/sh\n{body}\nexec /usr/bin/git "$@"\n', encoding="utf-8")
    program.chmod(0o755)
    return GitRunner(GitTrustPolicy(trusted_roots=(str(folder),)))


def test_git_is_asked_once_for_each_content(tmp_path: Path) -> None:
    """Files read ahead, a second question and the same commit by its name start nothing.

    Nor does the list of the paths, which the tree was made from.
    """
    repository = _repository(tmp_path / "demo")
    repository.write_text("copy.md", "# Guide\n")
    repository.commit("test: add a file with the same content")
    log = tmp_path / "log"
    runner = _before_git(tmp_path / "tools", f'echo "$*" >> {shlex.quote(str(log))}')
    tree = read_committed_tree(runner, "demo", tmp_path / "demo", RepoKind.FLAGSHIP)
    log.write_text("", encoding="utf-8")
    tree.read_ahead(["assets/logo.bin", "docs/guide.md", "link.md", "absent.txt"])
    assert tree.blob("assets/logo.bin") == BINARY
    assert tree.show("docs/guide.md") == tree.show("copy.md") == "# Guide\n"
    assert tree.show("link.md") == "docs/guide.md"
    assert tree.blob_at(tree.revision, "copy.md") == b"# Guide\n"
    for _ in range(2):
        assert tree.blob("empty.txt") == b""
    tree.read_ahead(["empty.txt", "docs/guide.md", "copy.md"])
    asked = [line.split("safe.directory=")[1] for line in log.read_text().splitlines()]
    assert [line.split(" ", 1)[1] for line in asked] == [
        "cat-file --batch-check",
        "cat-file --batch",
        f"show {tree.revision}:empty.txt",
    ]


def test_a_file_too_large_to_read_ahead_is_refused_by_its_own_read(tmp_path: Path) -> None:
    """The other files are read, and the large one gives the error that it gives alone."""
    repository = _repository(tmp_path / "demo")
    repository.write_bytes("large.bin", b"x" * (8 * 1024**2 + 1))
    repository.commit("test: add a large file")
    tree = read_committed_tree(_runner(), "demo", tmp_path / "demo", RepoKind.FLAGSHIP)
    tree.read_ahead(["large.bin", "docs/guide.md", "assets/logo.bin"])
    assert tree.blob("assets/logo.bin") == BINARY
    with pytest.raises(OversizedReadError, match="git show failed"):
        tree.show("large.bin")


def test_a_lost_object_is_refused_when_it_is_read_ahead(tmp_path: Path) -> None:
    """A file that the tree names and the repository no longer holds is no empty file."""
    repository = _repository(tmp_path / "demo")
    tree = read_committed_tree(_runner(), "demo", tmp_path / "demo", RepoKind.FLAGSHIP)
    name = repository.git_command("rev-parse", "HEAD:docs/guide.md").stdout.strip()
    (repository.root / ".git/objects" / name[:2] / name[2:]).unlink()
    with pytest.raises(RepositoryError, match=f"git cat-file failed in .*Git has no blob {name}"):
        tree.read_ahead(["docs/guide.md", "assets/logo.bin"])


def test_other_bytes_than_the_tree_names_are_refused(tmp_path: Path) -> None:
    """A program that answers with another content is found by the hash of the object."""
    _repository(tmp_path / "demo")
    body = "case \"$*\" in *' show '*) echo another; exit 0;; esac"
    runner = _before_git(tmp_path / "tools", body)
    tree = read_committed_tree(runner, "demo", tmp_path / "demo", RepoKind.FLAGSHIP)
    with pytest.raises(RepositoryError, match=r"other bytes of docs/guide\.md than the tree"):
        tree.show("docs/guide.md")


def test_a_tree_moved_to_another_commit_reads_that_commit(tmp_path: Path) -> None:
    """What was read of one commit is never the answer for the other."""
    repository = _repository(tmp_path / "demo")
    first = read_committed_tree(_runner(), "demo", tmp_path / "demo", RepoKind.FLAGSHIP)
    assert first.show("docs/guide.md") == "# Guide\n"
    repository.write_text("docs/guide.md", "# Second\n")
    second = repository.commit("test: change the guide")
    assert replace(first, revision=second).show("docs/guide.md") == "# Second\n"
    assert replace(first, revision="").show("docs/guide.md") == ""
    assert first.show("docs/guide.md") == "# Guide\n"
    assert first.blob_at(second, "docs/guide.md") == b"# Second\n"


def test_the_paths_are_listed_once_when_the_tree_is_read(tmp_path: Path) -> None:
    """A later question about a file does not list the whole commit again."""
    repository = _repository(tmp_path / "demo")
    tree = read_committed_tree(_runner(), "demo", tmp_path / "demo", RepoKind.FLAGSHIP)
    folder = repository.git_command("rev-parse", "HEAD:docs").stdout.strip()
    (repository.root / ".git/objects" / folder[:2] / folder[2:]).unlink()
    assert tree.blob("link.md/none") is None
    assert tree.blob("empty.txt") == b""
    with pytest.raises(RepositoryError, match="git ls-tree failed"):
        read_committed_tree(_runner(), "demo", tmp_path / "demo", RepoKind.FLAGSHIP)


def test_the_own_commit_gives_links_and_no_submodule(tmp_path: Path) -> None:
    """A path at the own commit reads as at any other commit: a link gives its target."""
    repository = _repository(tmp_path / "demo")
    repository.git_command(
        "update-index", "--add", "--cacheinfo", f"160000,{'1' * 40},vendor/dependency"
    )
    repository.git_command("commit", "-q", "-m", "test: add a submodule entry")
    tree = read_committed_tree(_runner(), "demo", tmp_path / "demo", RepoKind.FLAGSHIP)
    later = repository.commit("test: move the head") if repository.write_text("new", "") else ""
    other = replace(tree, revision=later)
    for path in ("link.md", "vendor/dependency", "docs", "absent.txt", "empty.txt"):
        assert tree.blob_at(tree.revision, path) == other.blob_at(tree.revision, path)
