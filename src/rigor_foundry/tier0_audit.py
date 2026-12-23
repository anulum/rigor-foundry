# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tier 0 v2 repository audit
"""Audit one repository against the pinned Tier 0 v2 profile.

The audit reads the committed tree, takes the GitHub mirror's settings and the
PyPI state from a captured snapshot file (it makes no network call), reads the
repository's own ``v*`` tags, and evaluates all 133 rows: foundation, core,
publication, target and release. Owner decision records and sealed SLSA
verification packets enter only when the caller names them. The result is a
``rigor.tier0.v2`` document whose cells cover the profile exactly.
"""

from __future__ import annotations

import dataclasses
import hashlib
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final

from .model_primitives import require_git_object
from .tier0_profile import Tier0Profile
from .tier0_repository import CommittedTree, RemoteFacts, Tier0Snapshot
from .tier0_result import OPEN_STATUSES, Tier0Result, build_result
from .tier0_row_exceptions import RowException
from .tier0_rules_c import evaluate_core_rows
from .tier0_rules_digest import audit_rules_sha256
from .tier0_rules_f import evaluate_foundation_rows
from .tier0_rules_p import evaluate_publication_rows, evaluate_target_rows
from .tier0_rules_r import evaluate_release_rows
from .tier0_slsa_packets import find_slsa_verification_packets
from .tier0_view import Status, Tier0View, build_view

TIER0_SNAPSHOT_SCHEMA: Final = "rigor.tier0.snapshot.v1"
"""Schema of captured mirror and PyPI facts that do not say which commit they belong to."""
TIER0_SNAPSHOT_V2_SCHEMA: Final = "rigor.tier0.snapshot.v2"
"""Schema of the same facts with the repository and the commit they were captured for."""

_GITHUB_REPOSITORY: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]*/(?!\.{1,2}\Z)[A-Za-z0-9_.-]+\Z")


class Tier0AuditError(ValueError):
    """Raised when an audit input is malformed."""


@dataclasses.dataclass(frozen=True)
class SnapshotSource:
    """The repository and the commit a snapshot was captured for.

    Attributes
    ----------
    repository : str
        The GitHub repository as ``owner/name``.
    revision : str
        The full identifier of the commit.
    """

    repository: str
    revision: str


def evaluate_tier0_rows(view: Tier0View) -> dict[str, Status]:
    """Return the status of every row of every family for one repository.

    Parameters
    ----------
    view : Tier0View
        The repository.

    Returns
    -------
    dict[str, Status]
        Row id to status for the foundation, core, publication, target and
        release rows.
    """
    statuses: dict[str, Status] = {}
    for evaluate in (
        evaluate_foundation_rows,
        evaluate_core_rows,
        evaluate_publication_rows,
        evaluate_target_rows,
        evaluate_release_rows,
    ):
        statuses.update(evaluate(view))
    return statuses


def _decided_rows(view: Tier0View, statuses: Mapping[str, Status]) -> dict[str, str]:
    """Return the open rows that cited owner decisions take out, with the records' digests."""
    unknown = sorted(set(view.rows_taken_out) - set(statuses))
    if unknown:
        raise Tier0AuditError(f"an owner decision takes out rows the profile lacks: {unknown}")
    return {
        row_id: digest
        for row_id, digest in view.rows_taken_out.items()
        if statuses[row_id] in OPEN_STATUSES
    }


def _flag(remote: Mapping[str, object], name: str) -> bool:
    """Return a true/false mirror fact, false when absent."""
    value = remote.get(name, False)
    if not isinstance(value, bool):
        raise Tier0AuditError(f"snapshot remote.{name} must be true or false")
    return value


def _text(remote: Mapping[str, object], name: str) -> str:
    """Return a text mirror fact, empty when absent."""
    value = remote.get(name, "")
    if not isinstance(value, str):
        raise Tier0AuditError(f"snapshot remote.{name} must be a string")
    return value


def _names(remote: Mapping[str, object], name: str) -> tuple[str, ...]:
    """Return a list-of-names mirror fact, empty when absent."""
    value = remote.get(name, [])
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise Tier0AuditError(f"snapshot remote.{name} must be a list of strings")
    return tuple(value)


def _snapshot_fields(document: object) -> tuple[Mapping[str, object], SnapshotSource | None]:
    """Return a snapshot's fields and, for the second schema, what it was captured for."""
    if not isinstance(document, dict):
        raise Tier0AuditError("the snapshot must be a JSON object")
    schema = document.get("schema_version")
    if schema not in (TIER0_SNAPSHOT_SCHEMA, TIER0_SNAPSHOT_V2_SCHEMA):
        raise Tier0AuditError(
            f"the snapshot schema must be {TIER0_SNAPSHOT_SCHEMA} or {TIER0_SNAPSHOT_V2_SCHEMA}"
        )
    named = {"repository", "revision"} if schema == TIER0_SNAPSHOT_V2_SCHEMA else set()
    unknown = set(document) - {"schema_version", "remote", "pypi_published"} - named
    if unknown:
        raise Tier0AuditError(f"the snapshot has unknown fields: {sorted(unknown)}")
    if not named:
        return document, None
    repository = document.get("repository")
    if not isinstance(repository, str) or _GITHUB_REPOSITORY.match(repository) is None:
        raise Tier0AuditError("snapshot repository must be a GitHub repository as owner/name")
    try:
        revision = require_git_object(document.get("revision"), "snapshot revision")
    except ValueError as error:
        raise Tier0AuditError(str(error)) from error
    return document, SnapshotSource(repository, revision)


def parse_snapshot_source(document: object) -> SnapshotSource | None:
    """Return the repository and the commit a captured snapshot names.

    Parameters
    ----------
    document : object
        The parsed ``rigor.tier0.snapshot.v1`` or ``rigor.tier0.snapshot.v2``
        JSON document.

    Returns
    -------
    SnapshotSource | None
        What the snapshot was captured for; none for the first schema, which
        cannot say it.
    """
    return _snapshot_fields(document)[1]


def parse_snapshot_facts(document: object) -> tuple[RemoteFacts, bool]:
    """Return the mirror facts and the PyPI state of a captured snapshot.

    Parameters
    ----------
    document : object
        The parsed ``rigor.tier0.snapshot.v1`` or ``rigor.tier0.snapshot.v2``
        JSON document.

    Returns
    -------
    tuple[RemoteFacts, bool]
        The mirror's settings, absent fields at their defaults, and whether the
        package is published on PyPI.

    Raises
    ------
    Tier0AuditError
        When the document is not an object of one of these schemas, names an
        unknown field, or gives a field of the wrong type.
    """
    fields, _source = _snapshot_fields(document)
    published = fields.get("pypi_published", False)
    if not isinstance(published, bool):
        raise Tier0AuditError("snapshot pypi_published must be true or false")
    remote = fields.get("remote", {})
    if not isinstance(remote, dict):
        raise Tier0AuditError("snapshot remote must be an object")
    unknown = set(remote) - {field.name for field in dataclasses.fields(RemoteFacts)}
    if unknown:
        raise Tier0AuditError(f"snapshot remote has unknown fields: {sorted(unknown)}")
    facts = RemoteFacts(
        present=_flag(remote, "present"),
        visibility=_text(remote, "visibility"),
        has_pages=_flag(remote, "has_pages"),
        homepage=_text(remote, "homepage"),
        discussions=_flag(remote, "discussions"),
        secret_scanning=_flag(remote, "secret_scanning"),
        push_protection=_flag(remote, "push_protection"),
        branches=frozenset(_names(remote, "branches")),
        checks=_names(remote, "checks"),
        linear=_flag(remote, "linear"),
        signatures=_flag(remote, "signatures"),
        pypi_reviewer=_flag(remote, "pypi_reviewer"),
        pvr=_flag(remote, "pvr"),
        codeql_default=_flag(remote, "codeql_default"),
        tag_verified=_text(remote, "tag_verified"),
        topics=_names(remote, "topics"),
    )
    return facts, published


def decision_digests(records: Sequence[tuple[str, bytes]]) -> dict[str, str]:
    """Return the SHA-256 of each named owner decision record.

    Parameters
    ----------
    records : Sequence[tuple[str, bytes]]
        Each record's name and exact bytes.

    Returns
    -------
    dict[str, str]
        Name to hex digest.

    Raises
    ------
    Tier0AuditError
        When two records share a name.
    """
    digests: dict[str, str] = {}
    for name, data in records:
        if name in digests:
            raise Tier0AuditError(f"decision record {name!r} is named twice")
        digests[name] = hashlib.sha256(data).hexdigest()
    return digests


def audit_repository(
    profile: Tier0Profile,
    committed: CommittedTree,
    *,
    remote: RemoteFacts | None = None,
    pypi_published: bool = False,
    decisions: Mapping[str, str] | None = None,
    row_exceptions: tuple[RowException, ...] = (),
    evidence_root: Path | None = None,
    allowed_signers: Path | None = None,
    input_digests: Mapping[str, str] | None = None,
) -> Tier0Result:
    """Audit one committed tree and return its result.

    Parameters
    ----------
    profile : Tier0Profile
        The pinned profile; the cells must cover its rows exactly.
    committed : CommittedTree
        The repository at its audited revision.
    remote : RemoteFacts | None
        The captured mirror settings; absent means no mirror.
    pypi_published : bool
        Whether the package is published on PyPI.
    decisions : Mapping[str, str] | None
        Owner decision records by name and SHA-256; their digests are the
        approved decisions F32 accepts.
    row_exceptions : tuple[RowException, ...]
        The rows that these records take out. An open row becomes ``n/a`` when the
        repository's ``GOVERNANCE.md`` cites the record; a met row stays ``y``, and
        one whose stage has not started stays ``pending``.
    evidence_root : Path | None
        The evidence folder whose sealed SLSA packets R02 may cite.
    allowed_signers : Path | None
        The SSH allowed-signers file F20 verifies the head's signature against.
    input_digests : Mapping[str, str] | None
        Further inputs to record, by name and SHA-256.

    Returns
    -------
    Tier0Result
        The ``rigor.tier0.v2`` result. Its evidence digests name every decision
        record (``decision:<name>``) and every further input.
    """
    named = dict(decisions or {})
    snapshot = Tier0Snapshot(
        remote=remote or RemoteFacts(),
        pypi_published=pypi_published,
        release_tags=committed.release_tags(),
        approved_decision_digests=frozenset(named.values()),
        row_exceptions=row_exceptions,
        slsa_verification_packets=(
            find_slsa_verification_packets(evidence_root) if evidence_root is not None else ()
        ),
        allowed_signers=allowed_signers,
    )
    evidence = {f"decision:{name}": digest for name, digest in named.items()}
    evidence.update(input_digests or {})
    view = build_view(committed, snapshot)
    statuses = evaluate_tier0_rows(view)
    decided = _decided_rows(view, statuses)
    return build_result(
        profile,
        committed.name,
        committed.kind,
        committed.revision,
        {**statuses, **dict.fromkeys(decided, "n/a")},
        evidence,
        core_stage=view.core_stage,
        rules_sha256=audit_rules_sha256(),
        decided_rows=decided,
    )
