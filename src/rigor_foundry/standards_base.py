# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the admitted base a standards audit compares its commit against
"""Admit the base commit a standards audit compares the audited commit against.

A tag name proves nothing: a local lightweight tag, or one spelled like a
release, can sit anywhere in the history and shrink the comparison. The base is
therefore taken only from a record that selects it for this repository and this
exact audited commit:

- ``rigor.standards.release-base.v1`` names the previous release and the
  commit it peels to, and the tip the release was selected for;
- ``rigor.standards.pr-base.v1`` names a pull request, its exact head and its
  base commit.

A record has authority only when its digest is pinned. RIGOR pins none yet, so
a record is admitted for production only after its pin lands in its own
commit; a dry run may pin one. Neither the caller's environment nor any tag the
repository holds can select the base.

The record must name the audited repository and commit, and its base must be a
commit object (never an annotated tag's own id), held by the repository and a
strict ancestor of the audited commit, read from the commit objects
themselves (local grafts make the ancestry unverifiable). Anything else leaves
the comparison unassessed, with a coded reason; nothing is guessed.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Final, cast

from .jcs import load_json_document
from .tier0_repository import CommittedTree, RepositoryError

RELEASE_BASE_SCHEMA: Final = "rigor.standards.release-base.v1"
PR_BASE_SCHEMA: Final = "rigor.standards.pr-base.v1"
PINNED_RELEASE_BASE_SHA256: Final[str | None] = None
"""SHA-256 of the release-base record with authority; none exists yet."""
PINNED_PR_BASE_SHA256: Final[str | None] = None
"""SHA-256 of the pull-request base record with authority; none exists yet."""
_COMMIT: Final = re.compile(r"[0-9a-f]{40}")
_RELEASE_FIELDS: Final = frozenset(
    {"schema_version", "repository", "release", "release_commit", "tip_commit"}
)
_PR_FIELDS: Final = frozenset(
    {"schema_version", "repository", "pull_request", "head_commit", "base_commit"}
)


@dataclass(frozen=True)
class BaseRecord:
    """One record selecting the base of a comparison, and the SHA-256 of its bytes.

    ``kind`` is ``release`` or ``pull-request``; ``selector`` is the release's
    name or the pull request's number as ``#<number>``.
    """

    kind: str
    repository: str
    selector: str
    base_commit: str
    tip_commit: str
    sha256: str


@dataclass(frozen=True)
class BaseAdmission:
    """What became of a base record: the admitted base commit or the reasons it was not."""

    record: BaseRecord
    base_commit: str | None
    reasons: tuple[dict[str, str], ...]

    def to_dict(self, *, pinned: bool) -> dict[str, object]:
        """Return the record's identity, its base when admitted, and whether it is pinned."""
        return {
            "kind": self.record.kind,
            "repository": self.record.repository,
            "selector": self.record.selector,
            "base_commit": self.record.base_commit,
            "tip_commit": self.record.tip_commit,
            "record_sha256": self.record.sha256,
            "admitted": self.base_commit is not None,
            "pinned": pinned,
        }


def _fields(data: bytes, label: str, schema: str, names: frozenset[str]) -> dict[str, object]:
    """Return a record's members after checking its exact field set and schema."""
    document = load_json_document(data, label=label)
    if not isinstance(document, dict) or set(document) != names:
        raise ValueError(f"the {label} must have exactly {sorted(names)}")
    fields = cast(dict[str, object], document)
    if fields["schema_version"] != schema:
        raise ValueError(f"the {label}'s schema_version is not {schema}")
    repository = fields["repository"]
    if not isinstance(repository, str) or not repository.strip():
        raise ValueError(f"the {label}'s repository must be a non-empty string")
    return fields


def _commit(value: object, name: str) -> str:
    """Return a full lowercase commit id or refuse the record."""
    if not isinstance(value, str) or _COMMIT.fullmatch(value) is None:
        raise ValueError(f"{name} must be a full lowercase commit id")
    return value


def parse_release_base(data: bytes) -> BaseRecord:
    """Return one release-base record.

    Parameters
    ----------
    data : bytes
        The record exactly as read.

    Returns
    -------
    BaseRecord
        The repository, the release's name, the commit it peels to, the tip it
        was selected for and the SHA-256 of the bytes.

    Raises
    ------
    ValueError
        When the document is not a release-base record or a member is malformed.
    """
    fields = _fields(data, "release base record", RELEASE_BASE_SCHEMA, _RELEASE_FIELDS)
    release = fields["release"]
    if not isinstance(release, str) or not release.strip():
        raise ValueError("release must be a non-empty string")
    return BaseRecord(
        kind="release",
        repository=cast(str, fields["repository"]),
        selector=release,
        base_commit=_commit(fields["release_commit"], "release_commit"),
        tip_commit=_commit(fields["tip_commit"], "tip_commit"),
        sha256=hashlib.sha256(data).hexdigest(),
    )


def parse_pr_base(data: bytes) -> BaseRecord:
    """Return one pull-request base record.

    Parameters
    ----------
    data : bytes
        The record exactly as read.

    Returns
    -------
    BaseRecord
        The repository, the pull request's number, its base and exact head
        commits and the SHA-256 of the bytes.

    Raises
    ------
    ValueError
        When the document is not a pull-request base record or a member is
        malformed.
    """
    fields = _fields(data, "pull-request base record", PR_BASE_SCHEMA, _PR_FIELDS)
    number = fields["pull_request"]
    if isinstance(number, bool) or not isinstance(number, int) or number < 1:
        raise ValueError("pull_request must be a positive integer")
    return BaseRecord(
        kind="pull-request",
        repository=cast(str, fields["repository"]),
        selector=f"#{number}",
        base_commit=_commit(fields["base_commit"], "base_commit"),
        tip_commit=_commit(fields["head_commit"], "head_commit"),
        sha256=hashlib.sha256(data).hexdigest(),
    )


def _refusal(record: BaseRecord, tree: CommittedTree, repository: str) -> tuple[str, str] | None:
    """Return the first reason the record cannot select a base for this commit, if any."""
    if record.repository != repository:
        return "base-other-repository", f"the record is for {record.repository}"
    if record.tip_commit != tree.revision:
        return (
            "base-tip-mismatch",
            f"the record selects its base for {record.tip_commit}, not the audited commit",
        )
    kind = tree.object_type(record.base_commit)
    if not kind:
        return "base-not-held", f"the repository does not hold {record.base_commit}"
    if kind != "commit":
        return "base-not-a-commit", f"{record.base_commit} is a {kind} object, not a commit"
    if record.base_commit == tree.revision:
        return "base-is-tip", "the base is the audited commit itself"
    try:
        descends = tree.is_ancestor(record.base_commit, tree.revision)
    except RepositoryError as error:
        return "base-ancestry-unverifiable", str(error)
    if not descends:
        return "base-not-ancestor", f"{record.base_commit} is not in the audited commit's history"
    return None


def admit_base(record: BaseRecord, tree: CommittedTree, repository: str) -> BaseAdmission:
    """Admit a record's base for the audited commit, or say why it cannot be admitted.

    Parameters
    ----------
    record : BaseRecord
        The parsed release-base or pull-request base record.
    tree : CommittedTree
        The audited commit's committed tree.
    repository : str
        The audited repository's name.

    Returns
    -------
    BaseAdmission
        The base commit when the record names this repository and commit and
        its base is a held commit object that is a strict ancestor; otherwise
        no base and the coded reason. Whether the record is pinned is decided
        by the caller.
    """
    refused = _refusal(record, tree, repository)
    if refused is not None:
        code, detail = refused
        return BaseAdmission(record, None, ({"code": code, "detail": detail},))
    return BaseAdmission(record, record.base_commit, ())
