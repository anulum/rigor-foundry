# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tier 0 v2 SLSA Build L3 signer workflows
"""Find the newest release of a repository and its SLSA Build L3 signer workflows (R02).

The rule for the SLSA GitHub generator is ported from the ecosystem's reviewed profile
checker (sha256 ``78c962c9…``): the caller may not hold write permissions, and the call is
pinned to a full commit id with the generator's own scopes.

A build workflow of the repository itself is read by the release gate
(:func:`rigor_foundry.standards_release_workflow.release_shape`), so the audit and the gate
have one opinion about one workflow. All of it is read at the commit of the newest
release, because a workflow that was repaired later signed nothing. The module stays
AGPL-3.0-or-later as one of RIGOR-FOUNDRY's hybrid modules, by the rights holder's
decision recorded in ``REUSE.toml``.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import NamedTuple

from .standards_release_workflow import SAME_REPOSITORY, UNREVIEWED_CALLEE, release_shape
from .tier0_repository import CommittedTree, RepositoryError
from .tier0_workflow_yaml import Workflow, parse_workflow

Permissions = dict[str, str] | str | None

SLSA_GENERATOR_CALL_RE = re.compile(
    r"^slsa-framework/slsa-github-generator/\.github/workflows/([A-Za-z0-9_.-]+\.ya?ml)@([0-9a-f]{40})$"
)
EXPECTED_OWNER = "anulum"
_WORKFLOWS = ".github/workflows/"
_WORKFLOW_FILE = re.compile(r"\.github/workflows/[^/]+\.ya?ml")
"""A file that GitHub reads as a workflow; it reads none in a folder below."""


_TAG = re.compile(r"v([0-9]{1,18}(?:\.[0-9]{1,18})*)(?!\.?[0-9])(.*)", re.DOTALL)
_PART = re.compile(r"([0-9]{1,18})|([a-z]+)")
_AFTER = re.compile(r"\+|[-._]?post")
"""The start of an ending that makes a release later than its plain number."""


class Release(NamedTuple):
    """One release of a repository.

    Attributes
    ----------
    tag : str
        The name of its tag.
    commit : str
        The commit that the tag names.
    """

    tag: str
    commit: str


class _Version(NamedTuple):
    """What orders the tags of two releases: numbers, then the kind of ending, then its parts."""

    numbers: tuple[int, ...]
    ending: int
    parts: tuple[tuple[bool, int, str], ...]


def _version(tag: str) -> _Version | None:
    """Return the version of a ``v*`` tag, or ``None`` when it does not start with a number.

    ``v1.0`` and ``v1.0.0`` are one version. An ending such as ``rc1`` or ``-beta.2`` comes
    before the plain number, ``.post1`` and ``+build`` after it. The parts of two endings
    are compared in turn: a number before a word, and ``dev`` before every other word.
    """
    found = _TAG.fullmatch(tag)
    if found is None:
        return None
    numbers = [int(number) for number in found[1].split(".")]
    while numbers[-1:] == [0]:
        numbers.pop()
    ending = found[2].lower()
    kind = 1 if not ending else 2 if _AFTER.match(ending) else 0
    parts = tuple(
        (bool(word), int(number or 0), "" if word == "dev" else word)
        for number, word in _PART.findall(ending)
    )
    return _Version(tuple(numbers), kind, parts)


def newest_release(tree: CommittedTree) -> Release | None:
    """Return the release with the highest version in the history of a revision.

    Parameters
    ----------
    tree : CommittedTree
        The repository at the audited revision.

    Returns
    -------
    Release | None
        The release, or ``None`` when no ``v*`` tag with a version names a commit of that
        history, or when the history cannot be read completely.
    """
    found = [
        (version, tag, commit)
        for tag, commit in tree.release_tags().items()
        if (version := _version(tag)) is not None
    ]
    try:
        for _order, tag, commit in sorted(found, reverse=True):
            if tree.object_type(commit) == "commit" and tree.is_ancestor(commit, tree.revision):
                return Release(tag, commit)
    except RepositoryError:
        return None
    return None


def _no_write_permissions(permissions: Permissions) -> bool:
    """Return whether permissions grant no write scope (absent, ``read-all`` or read/none)."""
    if permissions is None:
        return True
    if isinstance(permissions, str):
        return permissions == "read-all"
    return all(value in {"read", "none"} for value in permissions.values())


def _valid_generator_job_permissions(permissions: Permissions) -> bool:
    """Return whether a generator call holds ``id-token: write`` and ``contents: read`` only."""
    if not isinstance(permissions, dict):
        return False
    if permissions.get("id-token") != "write" or permissions.get("contents") != "read":
        return False
    if not set(permissions) <= {"id-token", "contents", "actions", "attestations"}:
        return False
    if permissions.get("actions", "read") not in {"read", "none"}:
        return False
    return permissions.get("attestations", "none") in {"write", "read", "none"}


def _generators(caller: Workflow) -> Iterator[tuple[str, str]]:
    """Yield each conforming call of the SLSA GitHub generator."""
    if not _no_write_permissions(caller.permissions):
        return
    for job in caller.jobs.values():
        generator = SLSA_GENERATOR_CALL_RE.fullmatch(job.uses)
        if generator and _valid_generator_job_permissions(job.permissions):
            yield (
                "generator",
                f"slsa-framework/slsa-github-generator/{_WORKFLOWS}{generator[1]}",
            )


def _own(tree: CommittedTree, path: str, tag: str) -> Iterator[tuple[str, str]]:
    """Yield the repository's own build workflow when the release gate accepts its call."""
    shape = release_shape(
        tree,
        github=f"{EXPECTED_OWNER}/{tree.name.lower()}",
        source_commit=tree.revision,
        tag_name=tag,
        caller_path=path,
        policy=None,
    )
    if shape.call is None:
        return
    workflow = f"{shape.call.repository}/{shape.call.path}"
    if shape.classification == SAME_REPOSITORY:
        yield "same-repository", workflow
    elif [reason["detail"] for reason in shape.reasons] == [UNREVIEWED_CALLEE]:
        yield "by-commit", workflow


def matching_l3_signer_workflows(tree: CommittedTree, tag: str) -> list[tuple[str, str]]:
    """Return the SLSA Build L3 signer workflows that a release calls.

    Parameters
    ----------
    tree : CommittedTree
        The repository at the commit of the release.
    tag : str
        The release's tag; empty when no release is known.

    Returns
    -------
    list[tuple[str, str]]
        A kind and ``owner/repository/workflow`` for each: ``generator`` for a conforming
        call of the SLSA GitHub generator, ``same-repository`` for a local call of a build
        workflow that holds every condition of the release gate, and ``by-commit`` for a
        call of the repository's own workflow at a commit, whose build only a reviewed
        policy entry can establish.
    """
    matches: list[tuple[str, str]] = []
    workflows = [*filter(_WORKFLOW_FILE.fullmatch, tree.files)]
    tree.read_ahead(workflows)
    for path in workflows:
        caller = parse_workflow(tree.show(path))
        if not caller.triggers - {"workflow_call"}:
            continue
        matches.extend(_generators(caller))
        if tree.name:
            matches.extend(_own(tree, path, tag))
    return matches
