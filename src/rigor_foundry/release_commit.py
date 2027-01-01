# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the commit that carries the documents of a release
"""Hold the commit of a release against the audited commit that its documents describe.

The documents are made from the audited commit and committed after it, so a release never
tags the audited commit itself. The audit counts for the release only when the documents
are all that differs. The signature of the statement is not read here.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final, cast

from .conformance import (
    OUTPUTS,
    PREDICATE,
    STATEMENT,
    Claim,
    ConformanceMetadata,
    brand_position,
    digest,
    marked_readme,
    readme_prefix,
)
from .git_provenance import GitRunner
from .jcs import load_json_document
from .tier0_repository import CommittedTree, RepoKind, RepositoryError, read_committed_tree

_README: Final = "README.md"
_ROWS: Final = frozenset({"practices", "standards"})
"""What the predicate of a statement holds besides its metadata."""
_BOUND: Final = tuple(name for name in OUTPUTS if name != STATEMENT)
"""The documents that the statement binds."""


class ReleaseCommitError(ValueError):
    """The commit is not the audited one with the documents of its release."""


@dataclass(frozen=True)
class ReleaseCommit:
    """A commit that differs from the audited one by its release documents alone.

    Attributes
    ----------
    commit : str
        The commit that the release tags.
    audited : str
        Its only parent, which the documents describe.
    repository : str
        The repository that the statement names.
    version : str
        The version that the statement names.
    documents : tuple[str, ...]
        The documents that the commit changed, sorted.
    """

    commit: str
    audited: str
    repository: str
    version: str
    documents: tuple[str, ...]


@dataclass(frozen=True)
class BoundDocument:
    """One document of a release and what the statement that binds it says.

    Attributes
    ----------
    metadata : ConformanceMetadata
        The release.
    practices : tuple[Claim, ...]
        Its engineering practices.
    data : bytes
        The bytes of the document.
    """

    metadata: ConformanceMetadata
    practices: tuple[Claim, ...]
    data: bytes


def _claims(rows: object) -> tuple[Claim, ...]:
    """Return the rows of a statement, refusing one with a field that is no text."""
    claims = tuple(Claim(**row) for row in cast(list[dict[str, str]], rows))
    if not all(isinstance(value, str) for claim in claims for value in vars(claim).values()):
        raise TypeError("a row of a statement holds only texts")
    return claims


def _statement(data: bytes) -> tuple[ConformanceMetadata, tuple[Claim, ...], dict[str, str]]:
    """Return a statement's release, its practices and the digest of every document."""
    document = load_json_document(data, label=STATEMENT)
    try:
        fields = cast(Mapping[str, object], document)
        predicate = cast(Mapping[str, object], fields["predicate"])
        subjects = [
            (cast(str, row["name"]), cast(Mapping[str, str], row["digest"])["sha256"])
            for row in cast(list[Mapping[str, object]], fields["subject"])
        ]
        kind = fields["predicateType"]
        practices = _claims(predicate["practices"])
        metadata = {name: value for name, value in predicate.items() if name not in _ROWS}
    except (AttributeError, KeyError, TypeError) as error:
        raise ReleaseCommitError(f"{STATEMENT} is no statement about a release") from error
    if kind != PREDICATE or sorted(name for name, _digest in subjects) != sorted(_BOUND):
        raise ReleaseCommitError(f"{STATEMENT} does not bind the documents of a release")
    return ConformanceMetadata.from_mapping(metadata), practices, dict(subjects)


def bound_document(tree: CommittedTree, name: str) -> BoundDocument | None:
    """Return a document of the last release as the statement in the same commit binds it.

    The commit may be any later one. The statement is not signed, so this shows that both
    files come from the same run of the generator, and nothing about who ran it.

    Parameters
    ----------
    tree : CommittedTree
        The repository at one commit.
    name : str
        One of the documents that a statement binds.

    Returns
    -------
    BoundDocument | None
        The document. ``None`` when it or the statement is absent or no regular file, the
        statement is malformed or that of a rehearsal, or it binds other bytes.
    """
    try:
        statement, data = tree.blob(STATEMENT), tree.blob(name)
        if statement is None or data is None:
            return None
        metadata, practices, digests = _statement(statement)
    except (RepositoryError, ValueError):
        return None
    bound = not metadata.rehearsal and digests.get(name) == digest(data)
    return BoundDocument(metadata, practices, data) if bound else None


def _git(tree: CommittedTree, *arguments: str) -> bytes:
    """Return the output of one Git command that only reads."""
    safe = f"safe.directory={tree.path}"
    return tree.runner.run(tree.path, "-c", safe, *arguments).stdout


def _parents(tree: CommittedTree) -> list[str]:
    """Return the parents as the commit object names them, which its id binds."""
    headers = _git(tree, "cat-file", "commit", tree.revision).partition(b"\n\n")[0]
    lines = headers.decode("utf-8", errors="replace").split("\n")
    return [line.removeprefix("parent ") for line in lines if line.startswith("parent ")]


def _root_entries(tree: CommittedTree, commit: str) -> dict[str, tuple[str, str]]:
    """Return the mode and the object of every entry in the root of a commit.

    A folder is one entry, and its object changes with anything below it.
    """
    entries: dict[str, tuple[str, str]] = {}
    for entry in _git(tree, "ls-tree", "-z", commit).split(b"\0")[:-1]:
        fields, _tab, name = entry.partition(b"\t")
        mode, _kind, object_id = fields.decode("ascii").split(" ")
        entries[os.fsdecode(name)] = (mode, object_id)
    return entries


def _written_by_hand(readme: bytes) -> tuple[str, str]:
    """Return the text before and after the generated section of a README."""
    text = marked_readme(readme.decode("utf-8"))
    start, (begin, end) = brand_position(text)
    return readme_prefix(text, start, begin, end), text[start:]


def _changed_documents(tree: CommittedTree, audited: str) -> tuple[str, ...]:
    """Return the documents that differ from the audited commit, refusing any other change."""
    before, after = _root_entries(tree, audited), _root_entries(tree, tree.revision)
    changed = sorted(
        name for name in before.keys() | after.keys() if before.get(name) != after.get(name)
    )
    others = [name for name in changed if name not in OUTPUTS]
    if others:
        raise ReleaseCommitError(f"the commit changes more than the documents: {others}")
    regular = ("100644", "")
    modes = [name for name in changed if before.get(name, regular)[0] != after[name][0]]
    if modes:
        raise ReleaseCommitError(f"the commit changes the mode of a document: {modes}")
    if _README in changed:
        former, present = (
            _written_by_hand(tree.blob_at(commit, _README) or b"")
            for commit in (audited, tree.revision)
        )
        if former != present:
            raise ReleaseCommitError(f"{_README} differs outside its generated section")
    return tuple(changed)


def _named_commit(root: Path, revision: str | None, tag: str | None) -> CommittedTree:
    """Return the commit that an id or a tag names, and ``HEAD`` without either."""
    if tag is not None:
        if revision is not None:
            raise ReleaseCommitError("name a commit or a tag, not both")
        head = read_committed_tree(GitRunner(), root.name, root, RepoKind.MEMBER)
        revision = head.release_tags().get(tag)
        if revision is None:
            raise ReleaseCommitError(f"the checkout has no release tag {tag}")
    tree = read_committed_tree(GitRunner(), root.name, root, RepoKind.MEMBER, revision=revision)
    if tree.object_type(tree.revision) != "commit":
        raise ReleaseCommitError("the release does not name a commit")
    return tree


def check_release_commit(
    root: Path, *, revision: str | None = None, tag: str | None = None
) -> ReleaseCommit:
    """Return the commit of a release, or refuse one that differs by more than its documents.

    Parameters
    ----------
    root : Path
        The checkout, with the audited commit in its history.
    revision : str | None, default=None
        The full id of the commit; ``HEAD`` when neither it nor a tag is given.
    tag : str | None, default=None
        The tag of the release instead of an id. It has to be ``v`` and the version that the
        statement names.

    Returns
    -------
    ReleaseCommit
        The commit, the audited one and what differs between them.

    Raises
    ------
    ReleaseCommitError
        When both a commit and a tag are given, the tag is absent or belongs to another
        version, the commit holds no statement, other documents than the statement binds or
        those of a rehearsal, its only parent is not the audited commit, or it changes
        anything besides the documents.

    Notes
    -----
    A malformed statement or README ends with another ``ValueError``, and a checkout that Git
    cannot read or that lacks the commit with a ``RuntimeError``.
    """
    tree = _named_commit(root, revision, tag)
    statement = tree.blob(STATEMENT)
    if statement is None:
        raise ReleaseCommitError(f"the commit holds no {STATEMENT}")
    metadata, _practices, digests = _statement(statement)
    if metadata.rehearsal:
        raise ReleaseCommitError("the documents are those of a rehearsal")
    if tag not in {None, f"v{metadata.version}"}:
        raise ReleaseCommitError(f"{tag} is not the tag of version {metadata.version}")
    committed = {name: tree.blob(name) for name in _BOUND}
    differing = [
        name for name, data in committed.items() if data is None or digest(data) != digests[name]
    ]
    if differing:
        raise ReleaseCommitError(f"the statement binds other bytes of {differing}")
    audited = metadata.revision
    if _parents(tree) != [audited]:
        raise ReleaseCommitError(f"the only parent has to be the audited commit {audited}")
    if not tree.contains_commit(audited):
        raise ReleaseCommitError(f"the checkout lacks the audited commit {audited}")
    documents = _changed_documents(tree, audited)
    return ReleaseCommit(tree.revision, audited, metadata.repository, metadata.version, documents)
