# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — whether a repository's standards may be published
"""Decide whether a repository's standards and practice rows are complete enough to publish.

RIGOR computes completeness itself and reads no claim of it. The practice rows
come from its own Tier 0 result for the commit, applicability from the
registry, the claims from the standards profile and contradictions from the
claims' own checks. Decisions only an owner can make come from one
``rigor.standards.publication-decision.v1`` record: applicability sign-off,
the ``n/a`` rows, the regulatory determination and the inventories of owner
decisions and triage, every open item of which blocks on its own. The record
is current only when its digest is pinned; it binds the exact repository,
commit, Tier 0 profile, repository profile (the scope and the regulatory
facts, by :func:`repository_profile_digest` of the parsed profile, which
RIGOR computes itself), applicable standards and practice rows, so it cannot
be carried to another subject or scope.

Nothing here passes a control. The result is a ``publication`` block that is
complete only when every requirement holds and the decision is pinned.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Final, cast

from .jcs import load_json_document
from .model_primitives import parse_utc_timestamp, require_utc_timestamp
from .models import canonical_digest
from .standards_applicability import RepositoryProfile

PUBLICATION_DECISION_SCHEMA: Final = "rigor.standards.publication-decision.v1"
PINNED_PUBLICATION_DECISION_SHA256: Final[str | None] = None
"""SHA-256 of the publication decision with authority; none exists yet."""
PRACTICE_ROWS: Final = frozenset(
    f"{group}{number:02d}"
    for group, last in (("F", 38), ("P", 14), ("C", 50), ("R", 25), ("T", 7))
    for number in range(1, last + 1)
    if (group, number) != ("F", 33)
)
"""The ratified practice rows: F01–F38 except F33, P01–P14, C01–C50, R01–R25, T01–T07."""
_PROMOTED: Final = frozenset({"certified", "conformance-tested", "implements"})
_TARGETS: Final[Mapping[str, str]] = {
    "T01": "OpenSSF Best Practices gold",
    "T02": "OpenSSF Scorecard 10",
    "T03": "OpenSSF OSPS Baseline level 3",
    "T04": "SLSA level 3",
    "T05": "NIST SSDF practice map",
    "T06": "FAIR4RS principles",
    "T07": "EU Cyber Resilience Act readiness",
}
"""The rows of external standards that a repository holds as measured targets, by public name."""
_RELEASE_ROWS: Final = frozenset(row for row in PRACTICE_ROWS if row.startswith("R"))
_HEX64: Final = re.compile(r"[0-9a-f]{64}")
_COMMIT: Final = re.compile(r"[0-9a-f]{40}")
_FIELDS: Final = frozenset(
    {
        "schema_version",
        "repository",
        "commit_sha",
        "tier0_profile_sha256",
        "repository_profile_digest",
        "applicable_standards",
        "checker_rows",
        "applicability_signed_off",
        "signed_off_standards",
        "na_rows_signed_off",
        "regulatory_determination",
        "owner_decisions",
        "triage",
        "decided_at",
        "supersedes",
    }
)


def repository_profile_digest(profile: RepositoryProfile | None) -> str | None:
    """Return the canonical digest of a parsed repository profile, or ``None`` without one.

    The digest covers every fact the audit reads from the profile, so a
    decision bound to it is bound to the scope and regulatory facts the audit
    actually used, whatever digest of the profile's bytes a caller reports. A profile that
    states no kind has the digest that it had before profiles could state one.
    """
    if profile is None:
        return None
    return canonical_digest(
        {
            **({} if profile.kind is None else {"kind": profile.kind}),
            "repository": profile.repository,
            "scope_domains": None
            if profile.scope_domains is None
            else list(profile.scope_domains),
            "deployable_and_sellable": profile.deployable_and_sellable,
            "include_watch": profile.include_watch,
            "domain": profile.domain,
        }
    )


@dataclass(frozen=True)
class InventoryItem:
    """One owner decision or triage item, what it covers, and whether it is settled."""

    item_id: str
    subjects: frozenset[str]
    settled: bool


@dataclass(frozen=True)
class PublicationDecision:
    """The owner's decisions for publishing one repository commit, and their SHA-256."""

    repository: str
    commit_sha: str
    tier0_profile_sha256: str
    repository_profile_digest: str | None
    applicable_standards: frozenset[str]
    checker_rows: frozenset[str]
    applicability_signed_off: bool
    signed_off_standards: frozenset[str]
    na_rows: frozenset[str]
    determination_sha256: str | None
    owner_decisions: tuple[InventoryItem, ...]
    triage: tuple[InventoryItem, ...]
    decided_at: str
    supersedes: str | None
    sha256: str

    @property
    def decided(self) -> datetime:
        """Return the instant the decision was made."""
        return parse_utc_timestamp(self.decided_at, "decided_at")

    def signed_off(self, standard_id: str) -> bool:
        """Return whether the owner signed off the applicability of one standard."""
        return self.applicability_signed_off or standard_id in self.signed_off_standards


def _names(value: object, field: str) -> frozenset[str]:
    """Return a list of distinct non-empty strings as a set, or refuse."""
    if not isinstance(value, list):
        raise ValueError(f"{field} must be a list")
    items = cast(list[object], value)
    if not all(isinstance(item, str) and item.strip() for item in items):
        raise ValueError(f"{field} must hold non-empty strings")
    names = frozenset(cast(list[str], items))
    if len(names) != len(items):
        raise ValueError(f"{field} must not repeat an entry")
    return names


def _digest(value: object, field: str) -> str:
    """Return a lowercase SHA-256 hex digest, or refuse."""
    if not isinstance(value, str) or _HEX64.fullmatch(value) is None:
        raise ValueError(f"{field} must be a lowercase SHA-256 hex digest")
    return value


def _inventory(value: object, field: str, settled_state: str) -> tuple[InventoryItem, ...]:
    """Return an inventory of items with ``id``, ``subjects`` and ``state``, or refuse."""
    if not isinstance(value, list):
        raise ValueError(f"{field} must be a list")
    items: list[InventoryItem] = []
    for index, raw in enumerate(cast(list[object], value)):
        where = f"{field}[{index}]"
        if not isinstance(raw, dict) or set(raw) != {"id", "subjects", "state"}:
            raise ValueError(f"{where} must have exactly id, subjects and state")
        entry = cast(dict[str, object], raw)
        item_id, state = entry["id"], entry["state"]
        if not isinstance(item_id, str) or not item_id.strip():
            raise ValueError(f"{where}.id must be a non-empty string")
        if not isinstance(state, str) or state not in {settled_state, "open"}:
            raise ValueError(f"{where}.state must be {settled_state} or open")
        items.append(
            InventoryItem(item_id, _names(entry["subjects"], f"{where}.subjects"), state != "open")
        )
    if len({item.item_id for item in items}) != len(items):
        raise ValueError(f"{field} must not repeat an id")
    return tuple(items)


def _determination(value: object) -> str | None:
    """Return the verified SHA-256 of the determination text, or ``None`` when there is none."""
    if value is None:
        return None
    if not isinstance(value, dict) or set(value) != {"text", "sha256"}:
        raise ValueError("regulatory_determination must have exactly text and sha256")
    entry = cast(dict[str, object], value)
    text = entry["text"]
    if not isinstance(text, str) or not text.strip():
        raise ValueError("regulatory_determination.text must be a non-empty string")
    declared = _digest(entry["sha256"], "regulatory_determination.sha256")
    if hashlib.sha256(text.encode("utf-8")).hexdigest() != declared:
        raise ValueError("regulatory_determination.sha256 is not the digest of its text")
    return declared


def parse_publication_decision(data: bytes) -> PublicationDecision:
    """Return one publication decision.

    Parameters
    ----------
    data : bytes
        The decision exactly as read.

    Returns
    -------
    PublicationDecision
        Its subject, sets, sign-offs, verified determination digest, inventories,
        instant, the digest it supersedes and the SHA-256 of the bytes.

    Raises
    ------
    ValueError
        When the document is not a decision, a member is malformed or repeats an
        entry, or the determination's digest is not the digest of its text.
    """
    document = load_json_document(data, label="publication decision")
    if not isinstance(document, dict) or set(document) != _FIELDS:
        raise ValueError(f"the publication decision must have exactly {sorted(_FIELDS)}")
    fields = cast(dict[str, object], document)
    if fields["schema_version"] != PUBLICATION_DECISION_SCHEMA:
        raise ValueError(
            f"the publication decision's schema_version is not {PUBLICATION_DECISION_SCHEMA}"
        )
    repository, commit = fields["repository"], fields["commit_sha"]
    if not isinstance(repository, str) or not repository.strip():
        raise ValueError("repository must be a non-empty string")
    if not isinstance(commit, str) or _COMMIT.fullmatch(commit) is None:
        raise ValueError("commit_sha must be a full lowercase commit id")
    signed = fields["applicability_signed_off"]
    if not isinstance(signed, bool):
        raise ValueError("applicability_signed_off must be a boolean")
    supersedes = fields["supersedes"]
    scope = fields["repository_profile_digest"]
    return PublicationDecision(
        repository=repository,
        commit_sha=commit,
        tier0_profile_sha256=_digest(fields["tier0_profile_sha256"], "tier0_profile_sha256"),
        repository_profile_digest=(
            None if scope is None else _digest(scope, "repository_profile_digest")
        ),
        applicable_standards=_names(fields["applicable_standards"], "applicable_standards"),
        checker_rows=_names(fields["checker_rows"], "checker_rows"),
        applicability_signed_off=signed,
        signed_off_standards=_names(fields["signed_off_standards"], "signed_off_standards"),
        na_rows=_names(fields["na_rows_signed_off"], "na_rows_signed_off"),
        determination_sha256=_determination(fields["regulatory_determination"]),
        owner_decisions=_inventory(fields["owner_decisions"], "owner_decisions", "settled"),
        triage=_inventory(fields["triage"], "triage", "resolved"),
        decided_at=require_utc_timestamp(fields["decided_at"], "decided_at"),
        supersedes=None if supersedes is None else _digest(supersedes, "supersedes"),
        sha256=hashlib.sha256(data).hexdigest(),
    )


@dataclass(frozen=True)
class PublicationFacts:
    """What RIGOR established about the commit, which the decision cannot change."""

    row_statuses: Mapping[str, str]
    applicable: frozenset[str]
    unknown: frozenset[str]
    claims: Mapping[str, str]
    contradicted: frozenset[str]
    deployable: bool | None


def _reason(code: str, detail: str) -> dict[str, str]:
    """Return one coded reason."""
    return {"code": code, "detail": detail}


def _listed(names: frozenset[str] | set[str]) -> str:
    """Return names sorted and joined for a reason's detail."""
    return ", ".join(sorted(names))


def _standard_reasons(
    facts: PublicationFacts, decision: PublicationDecision | None
) -> tuple[list[dict[str, str]], list[str]]:
    """Return the reasons the standards block publication, and the pending standards.

    ``aligned`` and ``planned`` are honest answers of a published document. They need the
    owner's word that the standard applies, and block nothing more.
    """
    reasons: list[dict[str, str]] = []
    if not facts.claims:
        reasons.append(_reason("standards-empty", "the repository claims no standard"))
    pending: list[str] = []
    for standard in sorted(facts.applicable):
        if facts.claims.get(standard) in _PROMOTED:
            continue
        if decision is None or not decision.signed_off(standard):
            pending.append(standard)
        elif standard not in facts.claims:
            detail = f"{standard} is applicable and has no status"
            reasons.append(_reason("standard-unclaimed", detail))
    if pending:
        reasons.append(
            _reason(
                "applicability-pending", f"awaiting applicability sign-off: {', '.join(pending)}"
            )
        )
    if facts.unknown:
        detail = f"applicability is unknown: {_listed(facts.unknown)}"
        reasons.append(_reason("applicability-unknown", detail))
    if facts.contradicted:
        detail = f"contradicted at the commit: {_listed(facts.contradicted)}"
        reasons.append(_reason("claim-contradicted", detail))
    return reasons, pending


def _incomplete_rows(facts: PublicationFacts) -> set[str]:
    """Return the rows that are neither met, nor inapplicable, nor a target or the owner's.

    Only a target row may answer ``target``.
    """
    return {
        row
        for row, status in facts.row_statuses.items()
        if status in {"gap", "check", "pending"} or (status == "target" and row not in _TARGETS)
    }


def _targets(facts: PublicationFacts) -> dict[str, list[str]]:
    """Return the target rows that are open and those that do not apply yet.

    T04 is about released packages and T07 about software that is deployable and sellable.
    The release rows are all ``pending`` until something is released.
    """
    targets = {row for row in _TARGETS if facts.row_statuses.get(row) == "target"}
    unreleased = all(facts.row_statuses.get(row) == "pending" for row in _RELEASE_ROWS)
    waiting = targets & {
        *(["T04"] if unreleased else []),
        *(["T07"] if facts.deployable is False else []),
    }
    return {"open": sorted(targets - waiting), "not_applicable_yet": sorted(waiting)}


def named_targets(targets: Mapping[str, Sequence[str]]) -> dict[str, str]:
    """Return the public name of each target with what a document may say of it.

    Parameters
    ----------
    targets : Mapping[str, Sequence[str]]
        The ``targets`` of a publication block: the rows under ``open`` and under
        ``not_applicable_yet``.

    Returns
    -------
    dict[str, str]
        The name of the external standard, and ``open`` or ``not applicable yet``.
    """
    return {
        _TARGETS[row]: state
        for state in ("open", "not applicable yet")
        for row in targets[state.replace(" ", "_")]
    }


def _row_reasons(
    facts: PublicationFacts, decision: PublicationDecision | None
) -> list[dict[str, str]]:
    """Return the reasons the practice rows block publication."""
    reasons: list[dict[str, str]] = []
    rows = set(facts.row_statuses)
    if rows != PRACTICE_ROWS:
        detail = (
            f"missing {_listed(PRACTICE_ROWS - rows)}; unknown {_listed(rows - PRACTICE_ROWS)}"
        )
        reasons.append(_reason("checker-rows-incomplete", detail))
    owner = {row for row, status in facts.row_statuses.items() if status == "owner"}
    blocking = _incomplete_rows(facts)
    na = {row for row, status in facts.row_statuses.items() if status == "n/a"}
    if owner:
        reasons.append(_reason("owner-cell-unsettled", f"owner-only rows: {_listed(owner)}"))
    if blocking:
        reasons.append(_reason("row-incomplete", f"rows not y or n/a: {_listed(blocking)}"))
    signed = frozenset() if decision is None else decision.na_rows
    if na - signed:
        reasons.append(
            _reason("na-signoff-missing", f"n/a rows not signed off: {_listed(na - signed)}")
        )
    if signed - na:
        reasons.append(
            _reason("na-signoff-stale", f"signed off but not n/a: {_listed(signed - na)}")
        )
    return reasons


def _inventory_reasons(
    facts: PublicationFacts, decision: PublicationDecision
) -> list[dict[str, str]]:
    """Return the reasons the decision's inventories leave settlement unknown or contradicted."""
    reasons: list[dict[str, str]] = []
    owner = {row for row, status in facts.row_statuses.items() if status == "owner"}
    covered = {subject for item in decision.owner_decisions for subject in item.subjects}
    if owner - covered:
        detail = f"owner rows outside the inventory: {_listed(owner - covered)}"
        reasons.append(_reason("owner-inventory-incomplete", detail))
    settled_owner = {
        subject for item in decision.owner_decisions if item.settled for subject in item.subjects
    } & owner
    if settled_owner:
        detail = f"settled by decision but still owner rows: {_listed(settled_owner)}"
        reasons.append(_reason("owner-decision-contradicted", detail))
    blocking = _incomplete_rows(facts) | facts.contradicted
    triaged = {subject for item in decision.triage for subject in item.subjects}
    if blocking - triaged:
        detail = f"blockers outside the triage inventory: {_listed(blocking - triaged)}"
        reasons.append(_reason("triage-inventory-incomplete", detail))
    for code, items in (
        ("owner-decision-open", decision.owner_decisions),
        ("triage-open", decision.triage),
    ):
        for item in items:
            if not item.settled:
                reasons.append(_reason(code, f"{item.item_id} is still open"))
    return reasons


def evaluate_publication(
    facts: PublicationFacts, decision: PublicationDecision | None, *, pinned: bool
) -> dict[str, object]:
    """Return the ``publication`` block of one audit.

    Parameters
    ----------
    facts : PublicationFacts
        The commit's practice rows, applicability, claims and contradictions.
    decision : PublicationDecision | None
        The owner's decision for the commit, already checked to name it.
    pinned : bool
        Whether the decision's digest is the pinned current one.

    Returns
    -------
    dict[str, object]
        Whether publication is complete, the decision's digest, instant and the
        digest it supersedes, the pending sign-off count and standards, every coded
        reason that blocks it, and the target rows by name. A target blocks nothing and is
        never reported as reached.
    """
    reasons, pending = _standard_reasons(facts, decision)
    reasons += _row_reasons(facts, decision)
    if facts.deployable is None:
        reasons.append(
            _reason("deployable-unknown", "whether it is deployable and sellable is unknown")
        )
    elif facts.deployable and (decision is None or decision.determination_sha256 is None):
        detail = "a deployable and sellable repository needs its regulatory determination"
        reasons.append(_reason("regulatory-determination-missing", detail))
    if decision is None:
        reasons.append(_reason("decision-missing", "no publication decision was supplied"))
    else:
        if decision.applicable_standards != facts.applicable:
            detail = "the decision names another applicable standard set than the audit computes"
            reasons.append(_reason("decision-applicable-set-mismatch", detail))
        if decision.checker_rows != set(facts.row_statuses):
            detail = "the decision names another practice row set than the commit's Tier 0 result"
            reasons.append(_reason("decision-checker-rows-mismatch", detail))
        reasons += _inventory_reasons(facts, decision)
        if not pinned:
            detail = "the publication decision is not the pinned current one"
            reasons.append(_reason("decision-not-pinned", detail))
    return {
        "complete": not reasons,
        "decision_sha256": None if decision is None else decision.sha256,
        "decision_pinned": decision is not None and pinned,
        "decided_at": None if decision is None else decision.decided_at,
        "supersedes": None if decision is None else decision.supersedes,
        "pending_signoff_count": len(pending),
        "pending_signoff": pending,
        "reasons": reasons,
        "targets": _targets(facts),
    }
