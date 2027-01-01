# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the commit that a release tags
"""Accept a commit that adds only its documents to the audited one, and refuse every other."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from release_commit_support import (
    README,
    REPOSITORY,
    audited_repository,
    commit_documents,
    release_documents,
)
from repository_audit_git_repository import GitRepository

from rigor_foundry.cli import main
from rigor_foundry.conformance import OUTPUTS, STATEMENT, encode
from rigor_foundry.release_commit import ReleaseCommit, ReleaseCommitError, check_release_commit

Edit = Callable[[GitRepository], object]


def _changed_statement(documents: dict[str, bytes], change: Callable[[Any], object]) -> None:
    """Change the statement of the documents in place, as somebody without a key could."""
    statement = json.loads(documents[STATEMENT])
    change(statement)
    documents[STATEMENT] = encode(statement)


def test_a_commit_that_adds_the_documents_is_the_audited_one_and_them(tmp_path: Path) -> None:
    """The commit is found as the head, by its id, and by either kind of tag."""
    repository, audited = audited_repository(tmp_path / "atlas")
    commit = commit_documents(repository, release_documents(audited))
    expected = ReleaseCommit(commit, audited, REPOSITORY, "1.0.0", tuple(sorted(OUTPUTS)))
    assert check_release_commit(repository.root) == expected
    repository.git_command("tag", "--no-annotate", "v1.0.0")
    repository.write_bytes("src/atlas.py", b"VALUE = 2\n")
    repository.commit()
    assert check_release_commit(repository.root, revision=commit) == expected
    assert check_release_commit(repository.root, tag="v1.0.0") == expected
    repository.git_command("tag", "--force", "--annotate", "--message", "x", "v1.0.0", commit)
    assert check_release_commit(repository.root, tag="v1.0.0") == expected


def test_the_next_release_replaces_the_documents_of_the_last_one(tmp_path: Path) -> None:
    """The README then has a generated section already, and an equal document is no change."""
    repository, audited = audited_repository(tmp_path / "atlas")
    first = release_documents(audited)
    commit_documents(repository, first)
    repository.write_bytes("src/atlas.py", b"VALUE = 2\n")
    second_audited = repository.commit()
    second = release_documents(second_audited, readme=first["README.md"].decode(), version="1.1.0")
    commit = commit_documents(repository, second)
    release = check_release_commit(repository.root)
    assert (release.commit, release.audited, release.version) == (commit, second_audited, "1.1.0")
    assert release.documents == tuple(
        name for name in sorted(OUTPUTS) if first[name] != second[name]
    )
    assert "README.md" not in release.documents


@pytest.mark.parametrize(
    ("edit", "others"),
    [
        (lambda one: one.write_bytes("src/atlas.py", b"VALUE = 2\n"), r"\['src'\]"),
        (lambda one: one.write_bytes("docs/new.md", b"new\n"), r"\['docs'\]"),
        (lambda one: one.git_command("rm", "-q", "-r", "src"), r"\['src'\]"),
        (lambda one: one.write_bytes("compliance.md", b"other\n"), r"\['compliance\.md'\]"),
        (lambda one: one.write_bytes(".gitattributes", b"* text\n"), r"\['\.gitattributes'\]"),
    ],
)
def test_a_commit_that_changes_anything_else_is_refused(
    tmp_path: Path, edit: Edit, others: str
) -> None:
    """A changed, new or removed file is named by its entry in the root."""
    repository, audited = audited_repository(tmp_path / "atlas")
    edit(repository)
    commit_documents(repository, release_documents(audited))
    with pytest.raises(ReleaseCommitError, match=f"more than the documents: {others}$"):
        check_release_commit(repository.root)


def test_a_document_cannot_become_a_program(tmp_path: Path) -> None:
    """The bytes are those of the statement, only the mode is another."""
    repository, audited = audited_repository(tmp_path / "atlas")
    for name, data in release_documents(audited).items():
        repository.write_bytes(name, data)
    repository.git_command("add", "--all")
    repository.git_command("update-index", "--chmod=+x", "PRACTICES.md")
    repository.git_command("commit", "-m", "docs(release): add the documents")
    with pytest.raises(ReleaseCommitError, match=r"mode of a document: \['PRACTICES\.md'\]$"):
        check_release_commit(repository.root)


def test_a_document_cannot_be_a_link(tmp_path: Path) -> None:
    """Git keeps the target of a link as its content, which could be the bound bytes."""
    repository, audited = audited_repository(tmp_path / "atlas")
    for name, data in release_documents(audited).items():
        repository.write_bytes(name, data)
    repository.git_command("add", "--all")
    blob = repository.git_command("rev-parse", ":PRACTICES.md").stdout.strip()
    repository.git_command("update-index", "--cacheinfo", f"120000,{blob},PRACTICES.md")
    repository.git_command("commit", "-m", "docs(release): add the documents")
    with pytest.raises(RuntimeError, match=r"^PRACTICES\.md is not a regular file"):
        check_release_commit(repository.root)


def test_the_part_of_the_readme_that_people_write_stays(tmp_path: Path) -> None:
    """Documents made from another README bind it, but it was never audited."""
    repository, audited = audited_repository(tmp_path / "atlas")
    other = README.replace("Written by hand.", "Written later.")
    commit_documents(repository, release_documents(audited, readme=other))
    with pytest.raises(ReleaseCommitError, match=r"^README\.md differs outside its generated"):
        check_release_commit(repository.root)


def test_the_first_documents_replace_a_section_written_by_hand(tmp_path: Path) -> None:
    """The comments of the logos belong to the generated part; any other text was audited."""
    pending = (
        "# Atlas\n\nWritten by hand.\n\n<!-- standards:start -->\n"
        "<!-- tier0v2:hand-written pending-regeneration -->\n## Standards\n\nTyped.\n"
        '<!-- standards:end -->\n\n<p align="center">\n  <a href="https://example.org">\n'
        '    <img src="docs/protoscience_logo.png">\n  </a>\n</p>\n\nThe end.\n'
    )
    repository, _first = audited_repository(tmp_path / "atlas")
    repository.write_bytes("README.md", pending.encode())
    audited = repository.commit()
    commit_documents(repository, release_documents(audited, readme=pending))
    assert check_release_commit(repository.root).audited == audited
    later = release_documents(audited, readme=pending.replace("The end.", "Another end."))
    repository.git_command("reset", "--quiet", "--hard", audited)
    commit_documents(repository, later)
    with pytest.raises(ReleaseCommitError, match=r"^README\.md differs outside its generated"):
        check_release_commit(repository.root)


def test_the_statement_binds_every_document(tmp_path: Path) -> None:
    """A document edited after its making is named, and so is an absent one."""
    repository, audited = audited_repository(tmp_path / "atlas")
    documents = release_documents(audited)
    documents["COMPLIANCE.md"] += b"More.\n"
    commit = commit_documents(repository, documents)
    with pytest.raises(ReleaseCommitError, match=r"other bytes of \['COMPLIANCE\.md'\]$"):
        check_release_commit(repository.root, revision=commit)
    repository.git_command("reset", "-q", "--hard", audited)
    empty = hashlib.sha256(b"").hexdigest()
    documents = release_documents(audited)
    _changed_statement(documents, lambda one: one["subject"][0]["digest"].update(sha256=empty))
    del documents["COMPLIANCE.md"]
    commit_documents(repository, documents)
    with pytest.raises(ReleaseCommitError, match=r"other bytes of \['COMPLIANCE\.md'\]$"):
        check_release_commit(repository.root)


def test_a_commit_between_the_audit_and_the_documents_is_refused(tmp_path: Path) -> None:
    """It could change something and the next one could hide it."""
    repository, audited = audited_repository(tmp_path / "atlas")
    repository.git_command("commit", "-q", "--allow-empty", "-m", "test: nothing")
    commit_documents(repository, release_documents(audited))
    with pytest.raises(ReleaseCommitError, match=f"has to be the audited commit {audited}$"):
        check_release_commit(repository.root)


def test_a_merge_is_refused(tmp_path: Path) -> None:
    """A second parent brings a history that nobody audited."""
    repository, audited = audited_repository(tmp_path / "atlas")
    commit = commit_documents(repository, release_documents(audited))
    parents = ("-p", audited, "-p", commit)
    merge = repository.git_command("commit-tree", f"{commit}^{{tree}}", *parents, "-m", "test: x")
    with pytest.raises(ReleaseCommitError, match=r"^the only parent has to be"):
        check_release_commit(repository.root, revision=merge.stdout.strip())


def test_the_documents_of_a_rehearsal_are_refused(tmp_path: Path) -> None:
    """They prove nothing, whatever else is right."""
    repository, audited = audited_repository(tmp_path / "atlas")
    commit_documents(repository, release_documents(audited, rehearsal=True))
    with pytest.raises(ReleaseCommitError, match=r"^the documents are those of a rehearsal$"):
        check_release_commit(repository.root)


@pytest.mark.parametrize(
    ("statement", "reason"),
    [
        (b"[]", "is no statement about a release$"),
        (b'{"subject":[],"predicateType":"x"}', "is no statement about a release$"),
        (
            b'{"subject":[1],"predicateType":"x","predicate":{}}',
            "is no statement about a release$",
        ),
        (b'{"subject":[],"predicateType":"x","predicate":[]}', "is no statement about a release$"),
        (b'{"subject":[],"predicateType":"x","predicate":{}}', "is no statement about a release$"),
        (
            b'{"subject":[],"predicateType":"x","predicate":{"practices":[]}}',
            "does not bind the documents",
        ),
        (b"{", "not"),
    ],
)
def test_another_document_is_no_statement(tmp_path: Path, statement: bytes, reason: str) -> None:
    """Whatever stands in the file, the answer is a refusal with a reason."""
    repository, audited = audited_repository(tmp_path / "atlas")
    commit_documents(repository, {**release_documents(audited), STATEMENT: statement})
    with pytest.raises(ValueError, match=reason):
        check_release_commit(repository.root)


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (lambda one: one.update(predicateType="https://example.org/x"), "does not bind the doc"),
        (lambda one: one["subject"].append(one["subject"][0]), "does not bind the documents"),
        (lambda one: one["subject"].pop(), "does not bind the documents"),
        (lambda one: one["predicate"].pop("version"), r"missing \['version'\]"),
        (lambda one: one["predicate"].update(revision="main"), "revision is malformed"),
    ],
)
def test_a_changed_statement_is_refused(
    tmp_path: Path, change: Callable[[Any], object], reason: str
) -> None:
    """It names each document once, its own kind and a full commit."""
    repository, audited = audited_repository(tmp_path / "atlas")
    documents = release_documents(audited)
    _changed_statement(documents, change)
    commit_documents(repository, documents)
    with pytest.raises(ValueError, match=reason):
        check_release_commit(repository.root)


def test_the_tag_names_a_commit_of_its_version(tmp_path: Path) -> None:
    """An absent tag, one of another version and a tag of a tag are refused."""
    repository, audited = audited_repository(tmp_path / "atlas")
    commit = commit_documents(repository, release_documents(audited))
    repository.git_command("tag", "--annotate", "--message", "x", "v1.0.1")
    tag = repository.git_command("rev-parse", "v1.0.1").stdout.strip()
    with pytest.raises(ReleaseCommitError, match=r"^the checkout has no release tag v1\.0\.0$"):
        check_release_commit(repository.root, tag="v1.0.0")
    with pytest.raises(ReleaseCommitError, match=r"^v1\.0\.1 is not the tag of version 1\.0\.0$"):
        check_release_commit(repository.root, tag="v1.0.1")
    with pytest.raises(ReleaseCommitError, match=r"^the release does not name a commit$"):
        check_release_commit(repository.root, revision=tag)
    with pytest.raises(ReleaseCommitError, match=r"^name a commit or a tag, not both$"):
        check_release_commit(repository.root, revision=commit, tag="v1.0.1")


def test_a_repository_without_a_release_is_refused(tmp_path: Path) -> None:
    """Neither an empty repository nor a commit without a statement is a release."""
    empty = GitRepository.create(tmp_path / "empty")
    with pytest.raises(ReleaseCommitError, match=r"^the release does not name a commit$"):
        check_release_commit(empty.root)
    repository, _audited_commit = audited_repository(tmp_path / "atlas")
    with pytest.raises(
        ReleaseCommitError, match=r"^the commit holds no conformance\.intoto\.json"
    ):
        check_release_commit(repository.root)


def test_a_checkout_needs_the_audited_commit(tmp_path: Path) -> None:
    """A clone of the last commit alone cannot show what changed."""
    repository, audited = audited_repository(tmp_path / "atlas")
    commit_documents(repository, release_documents(audited))
    clone = tmp_path / "clone"
    address = repository.root.as_uri()
    repository.git_command("clone", "-q", "--depth", "1", address, str(clone))
    with pytest.raises(ReleaseCommitError, match=f"^the checkout lacks the audited .* {audited}$"):
        check_release_commit(clone)


def test_the_command_names_both_commits_or_says_why_not(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The exit status is 0 for a release and 2 for a refusal."""
    repository, audited = audited_repository(tmp_path / "atlas")
    commit = commit_documents(repository, release_documents(audited))
    root = str(repository.root)
    assert main(["release-commit", "--root", root]) == 0
    assert capsys.readouterr().out == (
        f"commit {commit} of example/atlas 1.0.0\n"
        f"differs from the audited commit {audited}\n"
        f"only by {', '.join(sorted(OUTPUTS))}\n"
    )
    assert main(["release-commit", "--root", root, "--revision", audited]) == 2
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == (
        "",
        "release commit refused: the commit holds no conformance.intoto.json\n",
    )
    assert main(["release-commit", "--root", root, "--tag", "v1.0.0"]) == 2
    assert capsys.readouterr().err.endswith("the checkout has no release tag v1.0.0\n")
