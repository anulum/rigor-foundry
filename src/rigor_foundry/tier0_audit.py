# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tier 0 v2 repository audit
"""Audit one repository against the pinned Tier 0 v2 profile.

The audit reads the committed tree, takes the GitHub mirror's settings and the
PyPI state from a captured snapshot file (it makes no network call), reads the
repository's own ``v*`` tags, leaves out those of another history, and evaluates all 133 rows: foundation, core,
publication, target and release. Owner decision records and sealed SLSA
verification packets enter only when the caller names them. The result is a
``rigor.tier0.v4`` document whose cells cover the profile exactly.
"""

from __future__ import annotations

import dataclasses
import hashlib
from collections.abc import Mapping, Sequence
from pathlib import Path

from .settings_snapshot import TIER0_SNAPSHOT_V3_SCHEMA, Tier0AuditError, snapshot_fields
from .tier0_core_languages import (
    evaluate_core_rows,
    out_of_scope_languages,
    unjudged_languages,
    unjudged_notes,
)
from .tier0_profile import Tier0Profile
from .tier0_release_tags import unrelated_release_tags
from .tier0_repository import CommittedTree, RemoteFacts, Tier0Snapshot
from .tier0_result import OPEN_STATUSES, Tier0Result, build_result
from .tier0_row_exceptions import RowException
from .tier0_rules_c import package_notes
from .tier0_rules_digest import audit_rules_sha256
from .tier0_rules_f import evaluate_foundation_rows
from .tier0_rules_p import (
    evaluate_publication_rows,
    evaluate_target_rows,
    publication_notes,
)
from .tier0_rules_r import evaluate_release_rows
from .tier0_slsa_packets import find_slsa_verification_packets
from .tier0_view import Status, Tier0View, build_view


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


def _flag(facts: Mapping[str, object], name: str, where: str = "remote.") -> bool | None:
    """Return a true/false fact, ``None`` when the snapshot does not have it."""
    if name not in facts:
        return None
    value = facts[name]
    if not isinstance(value, bool):
        raise Tier0AuditError(f"snapshot {where}{name} must be true or false")
    return value


def _text(remote: Mapping[str, object], name: str) -> str | None:
    """Return a text mirror fact, ``None`` when the snapshot does not have it."""
    if name not in remote:
        return None
    value = remote[name]
    if not isinstance(value, str):
        raise Tier0AuditError(f"snapshot remote.{name} must be a string")
    return value


def _names(remote: Mapping[str, object], name: str) -> tuple[str, ...] | None:
    """Return a list-of-names mirror fact, ``None`` when the snapshot does not have it."""
    if name not in remote:
        return None
    value = remote[name]
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise Tier0AuditError(f"snapshot remote.{name} must be a list of strings")
    return tuple(value)


def parse_snapshot_facts(document: object) -> tuple[RemoteFacts, bool | None]:
    """Return the mirror facts and the PyPI state of a captured snapshot.

    Parameters
    ----------
    document : object
        The parsed JSON document of schema ``rigor.tier0.snapshot.v1``, ``v2`` or ``v3``.

    Returns
    -------
    tuple[RemoteFacts, bool | None]
        The mirror's settings and whether the package is published on PyPI. A field that
        the document leaves out was not read and has the default of :class:`RemoteFacts`.

    Raises
    ------
    Tier0AuditError
        When the document is not an object of one of these schemas, names an
        unknown field, or gives a field of the wrong type.
    """
    fields, _source = snapshot_fields(document)
    published = _flag(fields, "pypi_published", "")
    remote = fields.get("remote", {})
    if not isinstance(remote, dict):
        raise Tier0AuditError("snapshot remote must be an object")
    known = {field.name for field in dataclasses.fields(RemoteFacts)}
    if fields["schema_version"] != TIER0_SNAPSHOT_V3_SCHEMA:
        known.remove("release_files")
    unknown = set(remote) - known
    if unknown:
        raise Tier0AuditError(f"snapshot remote has unknown fields: {sorted(unknown)}")
    branches = _names(remote, "branches")
    facts = RemoteFacts(
        present=_flag(remote, "present") is True,
        visibility=_text(remote, "visibility") or "",
        has_pages=_flag(remote, "has_pages"),
        homepage=_text(remote, "homepage"),
        discussions=_flag(remote, "discussions"),
        secret_scanning=_flag(remote, "secret_scanning"),
        push_protection=_flag(remote, "push_protection"),
        branches=None if branches is None else frozenset(branches),
        checks=_names(remote, "checks"),
        linear=_flag(remote, "linear"),
        signatures=_flag(remote, "signatures"),
        pypi_reviewer=_flag(remote, "pypi_reviewer"),
        pvr=_flag(remote, "pvr"),
        codeql_default=_flag(remote, "codeql_default"),
        tag_verified=_text(remote, "tag_verified"),
        topics=_names(remote, "topics"),
        release_files=_names(remote, "release_files"),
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
    pypi_published: bool | None = None,
    decisions: Mapping[str, str] | None = None,
    row_exceptions: tuple[RowException, ...] = (),
    evidence_root: Path | None = None,
    allowed_signers: Path | None = None,
    deployable_and_sellable: bool | None = None,
    kind_stated: bool = True,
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
        The captured mirror settings; absent means that nobody read them.
    pypi_published : bool | None
        Whether the package is published on PyPI; ``None`` when nobody looked.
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
    deployable_and_sellable : bool | None
        The owner's trigger as the repository profile states it, which decides whether
        P13 applies; ``None`` when nobody stated it.
    kind_stated : bool
        Whether somebody stated the kind of ``committed``, or it is the default of a
        command.
    input_digests : Mapping[str, str] | None
        Further inputs to record, by name and SHA-256.

    Returns
    -------
    Tier0Result
        The ``rigor.tier0.v4`` result. Its evidence digests name every decision
        record (``decision:<name>``) and every further input.
    """
    named = dict(decisions or {})
    unrelated = unrelated_release_tags(committed)
    snapshot = Tier0Snapshot(
        remote=remote or RemoteFacts(),
        pypi_published=pypi_published,
        release_tags=tuple(tag for tag in committed.release_tags() if tag not in unrelated),
        approved_decision_digests=frozenset(named.values()),
        row_exceptions=row_exceptions,
        slsa_verification_packets=(
            find_slsa_verification_packets(evidence_root) if evidence_root is not None else ()
        ),
        allowed_signers=allowed_signers,
        deployable_and_sellable=deployable_and_sellable,
    )
    evidence = {f"decision:{name}": digest for name, digest in named.items()}
    evidence.update(input_digests or {})
    view = build_view(committed, snapshot)
    statuses = evaluate_tier0_rows(view)
    decided = _decided_rows(view, statuses)
    cells: dict[str, str] = {**statuses, **dict.fromkeys(decided, "n/a")}
    return build_result(
        profile,
        committed.name,
        committed.kind,
        committed.revision,
        cells,
        evidence,
        core_stage=view.core_stage,
        unjudged_languages=unjudged_languages(view, cells),
        out_of_scope_languages=out_of_scope_languages(view, cells),
        rules_sha256=audit_rules_sha256(),
        kind_stated=kind_stated,
        unrelated_release_tags=unrelated,
        decided_rows=decided,
        row_notes={
            row_id: note
            for row_id, note in {
                **unjudged_notes(view, statuses),
                **package_notes(view, statuses),
                **publication_notes(view, statuses),
            }.items()
            if row_id not in decided
        },
    )
