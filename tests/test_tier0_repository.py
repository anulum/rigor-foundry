# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tier 0 v2 committed-tree view tests
"""Verify the read-only committed-tree view on real repositories."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from repository_audit_git_repository import GitRepository

from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.tier0_repository import (
    CommittedTree,
    RemoteFacts,
    RepoKind,
    RepositoryError,
    Tier0Snapshot,
    read_committed_tree,
    resolve_committed_revision,
)


@pytest.fixture(scope="module")
def runner() -> GitRunner:
    """Return one attested Git runner."""
    return GitRunner()


def _committed(tmp_path: Path) -> tuple[GitRepository, str]:
    """Return a repository with one commit of text, config and lock files."""
    repository = GitRepository.create(tmp_path / "repo")
    repository.write_text("README.md", "# Alpha\nSee the Documentation.\n")
    repository.write_text("tools/check.py", "import griffe\n")
    repository.write_text("deps.lock", "griffe==1.0\n")
    repository.write_bytes("data.bin", b"\x00\x01griffe\x02")
    return repository, repository.commit()


def test_the_view_lists_and_reads_the_committed_tree(tmp_path: Path, runner: GitRunner) -> None:
    """Tracked paths are listed, and only tracked paths are read at the revision."""
    repository, commit = _committed(tmp_path)
    repository.write_text("README.md", "# changed in the worktree only\n")
    tree = read_committed_tree(runner, "ALPHA", repository.root, RepoKind.FLAGSHIP)
    assert tree.revision == commit
    assert not tree.unborn_head
    assert tree.kind is RepoKind.FLAGSHIP
    assert set(tree.files) == {
        ".gitignore",
        "README.md",
        "tools/check.py",
        "deps.lock",
        "data.bin",
    }
    assert tree.show("README.md") == "# Alpha\nSee the Documentation.\n"
    assert tree.show("untracked.md") == ""


def test_grep_searches_text_files_with_paths_exclusions_and_case(
    tmp_path: Path, runner: GitRunner
) -> None:
    """The search ignores binary files and honours pathspecs, exclusions and case."""
    repository, _commit = _committed(tmp_path)
    tree = read_committed_tree(runner, "ALPHA", repository.root, RepoKind.MEMBER)
    assert tree.grep("griffe") == ("deps.lock", "tools/check.py")
    assert tree.grep("griffe", ("tools",)) == ("tools/check.py",)
    assert tree.grep("griffe", ("README.md",)) == ()
    assert tree.grep("griffe", exclude=("tools/*", "*.lock")) == ()
    assert tree.grep("documentation") == ()
    assert tree.grep("documentation", ignore_case=True) == ("README.md",)


def test_grep_names_a_file_as_the_tree_does(tmp_path: Path, runner: GitRunner) -> None:
    """A name with spaces, a line break, a colon or letters outside ASCII comes back unquoted."""
    names = ("a b.py", "line\nbreak.py", "prefix:HEAD.py", "súbor.py")
    repository = GitRepository.create(tmp_path / "names")
    for name in names:
        repository.write_text(name, "EDITION = 2022\n")
    repository.commit()
    tree = read_committed_tree(runner, "NAMES", repository.root, RepoKind.MEMBER)
    assert set(tree.grep("EDITION")) == set(names) <= set(tree.files)


def test_grep_refuses_a_git_failure(tmp_path: Path, runner: GitRunner) -> None:
    """A pattern Git cannot compile is a refusal, not a missing match."""
    repository, _commit = _committed(tmp_path)
    tree = read_committed_tree(runner, "ALPHA", repository.root, RepoKind.MEMBER)
    with pytest.raises(RepositoryError, match="git grep failed in ALPHA"):
        tree.grep("(unclosed")


def test_an_unborn_head_is_an_explicit_empty_state(tmp_path: Path, runner: GitRunner) -> None:
    """A branch without a commit yields no files, no reads and no matches."""
    repository = GitRepository.create(tmp_path / "empty")
    assert resolve_committed_revision(runner, repository.root) == ""
    tree = read_committed_tree(runner, "EMPTY", repository.root, RepoKind.MEMBER)
    assert tree.unborn_head
    assert tree.files == ()
    assert tree.show(".gitignore") == ""
    assert tree.grep(".") == ()


def test_a_pinned_revision_is_read_instead_of_head(tmp_path: Path, runner: GitRunner) -> None:
    """A parity roster's commit id pins the tree even after later commits."""
    repository, first = _committed(tmp_path)
    repository.write_text("NEW.md", "later\n")
    repository.commit("test: later commit")
    tree = read_committed_tree(runner, "ALPHA", repository.root, RepoKind.MEMBER, revision=first)
    assert tree.revision == first
    assert "NEW.md" not in tree.files


@pytest.mark.parametrize(
    ("revision", "message"),
    [
        ("HEAD", "is not a full commit id"),
        ("A" * 40, "is not a full commit id"),
        ("0" * 40, "is not a commit of ALPHA"),
    ],
)
def test_a_malformed_or_absent_pinned_revision_is_refused(
    tmp_path: Path, runner: GitRunner, revision: str, message: str
) -> None:
    """Only a full lower-case commit id present in the repository can be pinned."""
    repository, _commit = _committed(tmp_path)
    with pytest.raises(RepositoryError, match=message):
        read_committed_tree(runner, "ALPHA", repository.root, RepoKind.MEMBER, revision=revision)


@pytest.mark.parametrize(
    "head",
    [
        "1234567890123456789012345678901234567890\n",
        "ref: refs/tags/not-a-branch\n",
    ],
)
def test_a_head_that_is_neither_commit_nor_unborn_branch_is_refused(
    tmp_path: Path, runner: GitRunner, head: str
) -> None:
    """A dangling detached head or a non-branch symbolic head is a refusal."""
    repository, _commit = _committed(tmp_path)
    (repository.root / ".git" / "HEAD").write_text(head, encoding="utf-8")
    with pytest.raises(RepositoryError, match="neither a commit nor an unborn branch"):
        resolve_committed_revision(runner, repository.root)


def test_a_sha256_repository_head_is_refused(tmp_path: Path, runner: GitRunner) -> None:
    """A head whose branch exists but is not a SHA-1 commit id cannot be measured."""
    repository = GitRepository.create(tmp_path / "sha256", object_format="sha256")
    repository.write_text("README.md", "# Beta\n")
    repository.commit()
    with pytest.raises(RepositoryError, match="neither a commit nor an unborn branch"):
        resolve_committed_revision(runner, repository.root)


def test_the_snapshot_and_its_remote_facts_default_to_absent_evidence() -> None:
    """Without captured evidence the snapshot has no mirror and says that nobody looked."""
    snapshot = Tier0Snapshot()
    assert snapshot.remote == RemoteFacts()
    assert not snapshot.remote.present
    assert {value for name, value in vars(snapshot.remote).items() if name != "present"} == {
        "",
        None,
    }
    assert snapshot.pypi_published is None
    assert snapshot.release_tags == ()
    assert snapshot.approved_decision_digests == frozenset()
    assert snapshot.slsa_verification_packets == ()
    assert [kind.value for kind in RepoKind] == ["flagship", "member", "profile"]


def test_the_view_compares_by_content_not_by_runner(tmp_path: Path, runner: GitRunner) -> None:
    """Two views of the same tree are equal whatever runner read them."""
    repository, _commit = _committed(tmp_path)
    first = read_committed_tree(runner, "ALPHA", repository.root, RepoKind.MEMBER)
    second = read_committed_tree(GitRunner(), "ALPHA", repository.root, RepoKind.MEMBER)
    assert isinstance(first, CommittedTree)
    assert first == second


@pytest.mark.parametrize("reader", ["resolve", "read"])
def test_a_directory_inside_another_repository_is_refused(
    tmp_path: Path, runner: GitRunner, reader: str
) -> None:
    """A subdirectory never falls through to the enclosing repository's history."""
    repository, _commit = _committed(tmp_path)
    inner = repository.root / "tools"
    with pytest.raises(RepositoryError, match="is not the root of a repository"):
        if reader == "resolve":
            resolve_committed_revision(runner, inner)
        else:
            read_committed_tree(runner, "INNER", inner, RepoKind.MEMBER)


def test_a_directory_with_an_invalid_git_entry_inside_a_repository_is_refused(
    tmp_path: Path, runner: GitRunner
) -> None:
    """An empty ``.git`` directory does not make a nested directory its own repository."""
    repository, _commit = _committed(tmp_path)
    nested = repository.root / "vendor" / "copy"
    (nested / ".git").mkdir(parents=True)
    with pytest.raises(RepositoryError, match="is not its own repository root"):
        read_committed_tree(runner, "NESTED", nested, RepoKind.MEMBER)


def test_a_missing_repository_path_is_refused(tmp_path: Path, runner: GitRunner) -> None:
    """A path that does not exist is a refusal, not a Git error."""
    with pytest.raises(RepositoryError, match="cannot be resolved"):
        read_committed_tree(runner, "ABSENT", tmp_path / "absent", RepoKind.MEMBER)


def test_a_submodule_gitlink_is_listed_but_reads_as_empty(
    tmp_path: Path, runner: GitRunner
) -> None:
    """A committed gitlink stays in the tracked paths and has no text to read."""
    repository, first = _committed(tmp_path)
    repository.git_command("update-index", "--add", "--cacheinfo", f"160000,{first},vendor/sub")
    repository.git_command("commit", "-m", "test: add a submodule gitlink")
    tree = read_committed_tree(runner, "ALPHA", repository.root, RepoKind.MEMBER)
    assert "vendor/sub" in tree.files
    assert tree.gitlinks == frozenset({"vendor/sub"})
    assert tree.show("vendor/sub") == ""
    assert tree.show("README.md").startswith("# Alpha")


def test_a_git_failure_while_reading_is_a_refusal(tmp_path: Path, runner: GitRunner) -> None:
    """A tracked file whose object is gone is a refusal, never a bare runtime error."""
    repository, _commit = _committed(tmp_path)
    tree = read_committed_tree(runner, "ALPHA", repository.root, RepoKind.MEMBER)
    blob = repository.git_command("rev-parse", f"{tree.revision}:README.md").stdout.strip()
    (repository.root / ".git" / "objects" / blob[:2] / blob[2:]).unlink()
    with pytest.raises(RepositoryError, match="git show failed"):
        tree.show("README.md")


def test_the_view_records_the_canonical_root(tmp_path: Path, runner: GitRunner) -> None:
    """A symbolic link to the repository resolves to the repository's real root."""
    repository, _commit = _committed(tmp_path)
    link = tmp_path / "link"
    link.symlink_to(repository.root, target_is_directory=True)
    tree = read_committed_tree(runner, "ALPHA", link, RepoKind.MEMBER)
    assert tree.path == repository.root.resolve()


def test_paths_that_differ_only_in_an_undecodable_byte_stay_apart(
    tmp_path: Path, runner: GitRunner
) -> None:
    """Name each path losslessly, as the file list does, in changed files and matching lines."""
    repository, first = _committed(tmp_path)
    replacement, raw = "a\ufffd.md", "a\udcff.md"
    repository.write_text(replacement, "match\n")
    repository.write_bytes(raw, b"match\n")
    repository.commit("add two near names")
    tree = read_committed_tree(runner, "repo", repository.root, RepoKind.FLAGSHIP)
    assert {replacement, raw} <= set(tree.files)
    assert {replacement, raw} <= set(tree.changed_files(first))
    assert {path for path, _number, _text in tree.matching_lines("match")} == {replacement, raw}


def test_another_commit_is_read_only_when_the_repository_holds_it(
    tmp_path: Path, runner: GitRunner
) -> None:
    """``blob_at`` reads a file's exact bytes at another held commit; a malformed or absent answer reads as ``None``."""
    repository, first = _committed(tmp_path)
    repository.write_text("later.txt", "later\n")
    repository.commit("add a later file")
    tree = read_committed_tree(runner, "repo", repository.root, RepoKind.FLAGSHIP)
    assert tree.contains_commit(first)
    assert not tree.contains_commit("0" * 40)
    assert not tree.contains_commit("not-a-commit")
    assert tree.blob_at(tree.revision, "later.txt") == b"later\n"
    assert tree.blob_at(first, "later.txt") is None
    assert tree.blob_at("0" * 40, "later.txt") is None


def test_a_pinned_allowed_signers_file_decides_the_signature_status(
    tmp_path: Path, runner: GitRunner
) -> None:
    """The status follows the allowed-signers file given, not the repository's configuration."""
    repository = GitRepository.create(tmp_path / "signed")
    repository.write_text("README.md", "# x\n")
    repository.commit()
    key, other = tmp_path / "key", tmp_path / "other"
    for path in (key, other):
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "fixture", "-f", str(path)],
            check=True,
            capture_output=True,
        )
    repository.git_command("config", "gpg.format", "ssh")
    repository.git_command("config", "user.signingkey", str(key))
    repository.write_text("NOTES.md", "signed\n")
    repository.git_command("add", "NOTES.md")
    repository.git_command("commit", "-q", "-S", "-m", "docs: signed head")
    tree = read_committed_tree(runner, "signed", repository.root, RepoKind.FLAGSHIP)
    listed = tmp_path / "listed"
    listed.write_text(f"fixture@example.invalid {key.with_suffix('.pub').read_text()}")
    unlisted = tmp_path / "unlisted"
    unlisted.write_text(f"fixture@example.invalid {other.with_suffix('.pub').read_text()}")
    assert tree.signature_status(listed) == "G"
    assert tree.signature_status(unlisted) not in ("G", "")
    assert tree.signature_status() != "G"
