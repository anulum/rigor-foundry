# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — raw regular-file reads from a committed tree
"""Read the exact bytes of regular files at a commit, and refuse every other kind of entry."""

from __future__ import annotations

from functools import cache
from pathlib import Path

import pytest
from repository_audit_git_repository import GitRepository

from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.tier0_repository import RepoKind, RepositoryError, read_committed_tree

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
